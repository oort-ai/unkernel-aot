//! The guest's network, against servers in this process.

mod common;

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::WithFeatures;
use unkernel_aot::{Child, Command, Error, Machine, Network, Output};

const LIMIT: Duration = Duration::from_secs(60);

fn sh(script: &str, network: Network) -> Command {
    Command::new("sh").args(["-c", script]).network(network).timeout(LIMIT).with_features()
}

fn text(out: &Output) -> (i32, &str, &str) {
    (out.code, str::from_utf8(&out.stdout).unwrap(), str::from_utf8(&out.stderr).unwrap())
}

/// Serves each connection on a thread of its own, for as long as the test runs.
fn serve(f: impl Fn(TcpStream) + Send + Sync + Copy + 'static) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            std::thread::spawn(move || f(stream.unwrap()));
        }
    });
    port
}

fn host(port: u16) -> Network {
    Network::new().allow(format!("host.internal:{port}"))
}

#[test]
fn half_closed_connections() {
    // It answers when it has read everything.
    let port = serve(|mut s| {
        let mut all = String::new();
        s.read_to_string(&mut all).unwrap();
        write!(s, "{} {all}", all.len()).unwrap();
    });
    let out = sh(&format!("echo hello | nc host.internal {port}"), host(port)).output().unwrap();
    assert_eq!(text(&out), (0, "6 hello\n", ""));
}

#[test]
fn much_data_both_ways() {
    const SIZE: usize = 8 << 20;
    let port = serve(|mut s| {
        let mut sender = s.try_clone().unwrap();
        let thread = std::thread::spawn(move || {
            let data: Vec<u8> = (0..SIZE).map(|i| (i / 1000 % 251) as u8).collect();
            sender.write_all(&data).unwrap();
            sender.shutdown(Shutdown::Write).unwrap();
        });
        let mut received = Vec::new();
        s.read_to_end(&mut received).unwrap();
        thread.join().unwrap();
        assert_eq!(received.len(), SIZE);
    });
    let script = format!("head -c {SIZE} /dev/zero | nc host.internal {port}");
    let out = sh(&script, host(port)).output().unwrap();
    assert_eq!((out.code, out.stdout.len()), (0, SIZE));
    assert!(out.stdout.iter().enumerate().all(|(i, b)| *b == (i / 1000 % 251) as u8));
}

#[test]
fn many_connections() {
    let port = serve(|mut s| {
        let mut line = [0; 3];
        s.read_exact(&mut line).unwrap();
        // They are all open at the same time.
        std::thread::sleep(Duration::from_millis(300));
        s.write_all(&line).unwrap();
    });
    let script = format!(
        "for r in 1 2 3; do for i in $(seq 10 49); do (echo $i | nc host.internal {port}) & done; wait; done | sort | uniq -c | wc -l"
    );
    let out = sh(&script, host(port)).output().unwrap();
    assert_eq!(text(&out), (0, "40\n", ""));
}

#[test]
fn only_what_is_allowed() {
    let (port, other) = (serve(|mut s| s.write_all(b"yes").unwrap()), serve(|_| panic!("a connection")));
    let script = format!(
        "nc host.internal {port}; echo; \
         for a in host.internal:{other} 10.0.2.3:53 192.0.2.1; do wget -O - http://$a/ 2>&1 | tail -n 1; done; \
         nslookup example.com. > /tmp/out && exit 1; grep -c NXDOMAIN /tmp/out"
    );
    let start = Instant::now();
    let out = sh(&script, host(port)).output().unwrap();
    let (code, stdout, _) = text(&out);
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!((code, lines.len(), lines[0]), (0, 5, "yes"), "{stdout}");
    assert!(lines[1..4].iter().all(|l| l.contains("refused")), "{stdout}");
    // It is told, and does not have to wait.
    assert!(start.elapsed() < Duration::from_secs(5));

    // The host itself is not part of "all".
    let out = sh(&format!("nc 10.0.2.2 {other}; nc host.internal {other}"), Network::all()).output().unwrap();
    assert_eq!(out.code, 1);
}

#[test]
fn failures_get_through() {
    // Nobody listens, once this is dropped.
    let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let out = sh(&format!("wget -O - http://host.internal:{closed}/ 2>&1"), host(closed)).output().unwrap();
    assert!(out.code == 1 && text(&out).1.contains("refused"), "{out:?}");

    // The server hangs up while the guest sends.
    let port = serve(|mut s| s.read_exact(&mut [0; 10]).unwrap());
    let script = format!("cat /dev/zero | nc host.internal {port} > /dev/null; echo end");
    let out = sh(&script, host(port)).output().unwrap();
    assert_eq!(out.stdout, b"end\n");
}

/// The host's end is closed when the guest's is, however that ends.
#[test]
fn guest_goes_away() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let child = sh(&format!("nc host.internal {port} < /dev/zero"), host(port)).spawn().unwrap();
    let (mut stream, _) = listener.accept().unwrap();
    stream.set_read_timeout(Some(LIMIT)).unwrap();
    stream.read_exact(&mut [0; 1000]).unwrap();
    drop(child);
    match std::io::copy(&mut stream, &mut std::io::sink()) {
        Ok(_) => {}
        Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionReset),
    }
}

#[test]
fn datagrams() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buf = [0; 2000];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            buf[..n].reverse();
            socket.send_to(&buf[..n], from).unwrap();
        }
    });
    let script =
        format!("(printf abc; sleep 1; printf defg; sleep 1) | timeout 3 nc -u host.internal {port}");
    let out = sh(&script, host(port)).output().unwrap();
    assert_eq!(out.stdout, b"cbagfed");
}

#[test]
fn bad_configuration() {
    let error =
        Command::new("true").network(Network::new().allow("http://example.com")).output().unwrap_err();
    assert!(matches!(&error, Error::Config(why) if why.contains("http://example.com")), "{error}");
}

fn publish() -> Network {
    Network::new().publish(0, 80)
}

/// Sends something to a published port and reads the answer to its end.
fn try_ask(address: SocketAddr, question: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(address)?;
    // macOS refuses this if there was a reset already.
    let _ = stream.set_read_timeout(Some(LIMIT));
    stream.write_all(question)?;
    // Fails if there was a reset already. Reading tells that better.
    let _ = stream.shutdown(Shutdown::Write);
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer)?;
    Ok(answer)
}

/// Until something listens in the guest.
fn ask(child: &Child, question: &[u8]) -> Vec<u8> {
    let address = child.published(80).unwrap();
    let start = Instant::now();
    loop {
        match try_ask(address, question) {
            Ok(answer) => return answer,
            Err(e) => assert!(start.elapsed() < LIMIT, "{e}"),
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn published_port() {
    let child = sh("nc -lk -p 80 -e cat & nc -l -p 81 & wait", publish()).spawn().unwrap();
    let address = child.published(80).unwrap();
    assert!(address.ip().is_loopback() && child.published(81).is_none());
    assert_eq!(ask(&child, b"hello"), b"hello");

    // Much, both ways, and several at a time.
    let data: Vec<u8> = (0..4 << 20).map(|i| (i / 1000 % 251) as u8).collect();
    std::thread::scope(|s| {
        for _ in 0..3 {
            s.spawn(|| {
                let mut stream = TcpStream::connect(address).unwrap();
                let mut sender = stream.try_clone().unwrap();
                let sending = s.spawn(|| {
                    sender.write_all(&data).unwrap();
                    sender.shutdown(Shutdown::Write).unwrap();
                    drop(sender);
                });
                let mut answer = Vec::new();
                stream.read_to_end(&mut answer).unwrap();
                sending.join().unwrap();
                assert!(answer == data, "{} bytes", answer.len());
            });
        }
    });

    // The port is somebody else's, until the machine has ended.
    let taken = sh("true", Network::new().publish(address.port(), 80)).spawn().err().unwrap();
    assert!(taken.to_string().contains(&address.to_string()), "{taken}");
    drop(child);
    let next = Network::new().publish(address.port(), 80);
    assert_eq!(sh("true", next).output().unwrap().code, 0);
    assert!(TcpStream::connect(address).is_err());
}

#[test]
fn published_port_of_nobody() {
    let child = sh("echo ready; read x", publish()).stdin_piped().spawn();
    let mut child = child.unwrap();
    child.stdout.as_mut().unwrap().read_exact(&mut [0; 6]).unwrap();
    // It is told, and does not have to wait.
    let start = Instant::now();
    let error = try_ask(child.published(80).unwrap(), b"").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionReset);
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[test]
fn published_udp_port() {
    // Each of these serves one client.
    let script = "for i in 1 2; do nc -u -l -p 53 -e cat & done; wait";
    let child = sh(script, Network::new().publish_udp(0, 53)).spawn().unwrap();
    let address = child.published_udp(53).unwrap();
    assert!(address.ip().is_loopback() && child.published(53).is_none());
    let client = || {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(address).unwrap();
        socket.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        socket
    };
    let ask = |client: &UdpSocket, question: &[u8]| {
        let (start, mut buf) = (Instant::now(), [0; 9000]);
        // Until something listens in the guest. What was asked before can be answered late.
        while start.elapsed() < LIMIT {
            client.send(question).unwrap();
            while let Ok(n) = client.recv(&mut buf) {
                if buf[..n] == *question {
                    return;
                }
            }
        }
        panic!("no answer");
    };
    let clients = [client(), client()];
    ask(&clients[0], b"one");
    ask(&clients[1], b"two");
    ask(&clients[0], b"three");
    ask(&clients[1], &[7; 1000]);

    // The port is somebody else's, but only for UDP.
    let taken = sh("true", Network::new().publish_udp(address.port(), 53)).spawn().err().unwrap();
    assert!(taken.to_string().contains(&address.to_string()), "{taken}");
}

#[test]
fn pings() {
    // Finds the address of this host, and sends nothing.
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    let own = socket.connect("192.0.2.1:9").and_then(|()| socket.local_addr()).ok().map(|a| a.ip());
    let ping = |to: &str, seconds: u32, network| {
        let out =
            sh(&format!("ping -c 1 -W {seconds} {to} > /tmp/out; echo $?; cat /tmp/out"), network).output();
        String::from_utf8(out.unwrap().stdout).unwrap()
    };
    assert!(ping("10.0.2.2", 9, Network::all()).starts_with("0\n"));
    assert!(ping("192.0.2.1", 1, Network::new().allow("192.0.2.1:80")).starts_with("1\n"));
    let Some(own) = own.filter(|a| !a.is_loopback()) else { return };
    // Linux has a setting for who may.
    let kind = (socket2::Domain::IPV4, socket2::Protocol::ICMPV4);
    let may = cfg!(windows)
        || [socket2::Type::DGRAM, socket2::Type::RAW]
            .iter()
            .any(|t| socket2::Socket::new(kind.0, *t, Some(kind.1)).is_ok());
    let out = ping(&own.to_string(), if may { 9 } else { 1 }, Network::all());
    assert!(out.starts_with(if may { "0\n" } else { "1\n" }), "{out}");
    println!("{own}: {out}");
}

/// Publishing a port allows nothing else.
#[test]
fn published_port_is_all() {
    let other = serve(|_| panic!("a connection"));
    let script = format!("nc 10.0.2.2 {other}; echo $?; nslookup example.com. > /dev/null; echo $?");
    let out = sh(&script, publish()).output().unwrap();
    assert_eq!(out.stdout, b"1\n1\n");
}

/// What the guest sends just before it powers off gets through.
#[test]
fn answers_and_exits() {
    for _ in 0..5 {
        let child = sh("nc -l -p 80 -e head -c 100000 /dev/zero", publish()).spawn().unwrap();
        assert_eq!(ask(&child, b"").len(), 100_000);
        assert_eq!(child.wait_with_output().unwrap().code, 0);
    }
}

/// A client can tell an answer that was cut off from a whole one.
#[test]
fn killed_while_it_answers() {
    let child = sh("nc -lk -p 80 -e cat /dev/zero", publish()).spawn().unwrap();
    let start = Instant::now();
    let mut stream = loop {
        let mut stream = TcpStream::connect(child.published(80).unwrap()).unwrap();
        // macOS refuses this if there was a reset already.
        let _ = stream.set_read_timeout(Some(LIMIT));
        match stream.read_exact(&mut [0; 1000]) {
            Ok(()) => break stream,
            Err(e) => assert!(start.elapsed() < LIMIT, "{e}"),
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    drop(child);
    let result = std::io::copy(&mut stream, &mut std::io::sink());
    // There it cannot, but does not wait either.
    if result.is_err() || cfg!(not(target_vendor = "apple")) {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::ConnectionReset);
    }
}

/// The bundled initramfs on its own, which uses DHCP.
#[test]
fn stock_machine() {
    let port = serve(|mut s| s.write_all(b"it works").unwrap());
    let (tx, console) = mpsc::channel();
    let machine = Machine::builder()
        .network(host(port).publish(0, 80))
        .timeout(LIMIT)
        .console(move |bytes| drop(tx.send(bytes.to_vec())))
        .spawn()
        .unwrap();
    machine.write(format!("/usr/lib/kw/net wait; nc host.internal {port} < /dev/null\n"));
    let mut seen = Vec::new();
    while !String::from_utf8_lossy(&seen).contains("it works") {
        match console.recv_timeout(LIMIT) {
            Ok(bytes) => seen.extend(bytes),
            Err(_) => panic!("{}", String::from_utf8_lossy(&seen)),
        }
    }
    machine.write("nc -lk -p 80 -e echo hello\n");
    let start = Instant::now();
    while try_ask(machine.published(80).unwrap(), b"").ok().as_deref() != Some(b"hello\n") {
        assert!(start.elapsed() < LIMIT);
        std::thread::sleep(Duration::from_millis(20));
    }
}

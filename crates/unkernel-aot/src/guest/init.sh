#!/bin/busybox sh
# The guest's init for `Command`: sets the root file system up, runs the program
# in it, and connects its streams to the host.

export PATH=/bin
own=/.unkernel-aot box=/bin/busybox
. $own/config

shm_options=nosuid,nodev,mode=1777
if [ "$shm" ]; then
	# The kernel applies ours to the files that the host makes, which all users of the
	# guest can use. The other scripts set the usual one.
	umask 0
	# The host makes files in there, perhaps as soon as there is such a directory. So it
	# must never see the one below.
	mkdir -p $own/dev
	mount -t devtmpfs devtmpfs $own/dev
	mkdir -p $own/dev/shm
	mount -t tmpfs -o $shm_options tmpfs $own/dev/shm
	mount -o move $own/dev /dev
else
	mount -t devtmpfs devtmpfs /dev
fi
mount -t proc proc /proc
echo 0 > /proc/sys/kernel/printk
fail() {
	echo "unkernel-aot: $*" > /dev/hvc0
	poweroff -f
}

if [ "$image" ]; then
	root=$own/root lower=$own/image upper=$own/upper
	mkdir -p $root $lower $upper
	mount -t erofs -o ro /dev/wda $lower || fail "the image cannot be mounted"
	if [ "$layer" ]; then
		# It is of no use without all of its data.
		mount -t ext4 -o data_err=abort /dev/wdb $upper || fail "the layer cannot be mounted"
	else
		mount -t tmpfs -o mode=755 tmpfs $upper
	fi
	# A layer has them already, unless it is new.
	[ -d $upper/files ] || {
		mkdir -p $upper/new $upper/work
		# The merged root directory gets its owner and mode from here.
		chmod $(stat -c %a $lower) $upper/new
		chown $(stat -c %u:%g $lower) $upper/new
		mv $upper/new $upper/files
	}
	mount -t overlay -o lowerdir=$lower,upperdir=$upper/files,workdir=$upper/work overlay $root ||
		fail "the overlay cannot be mounted"
	cd $root
	mkdir -p -m 755 dev proc sys
	mount -t devtmpfs devtmpfs dev
else
	root=/
	cd /
	mkdir -p -m 755 run root tmp
	chmod 1777 tmp
fi

# What container runtimes provide.
mount -t sysfs -o nosuid,nodev,noexec sysfs sys
ln -sf /proc/self/fd dev/fd
ln -sf /proc/self/fd/0 dev/stdin
ln -sf /proc/self/fd/1 dev/stdout
ln -sf /proc/self/fd/2 dev/stderr
mkdir -p dev/pts dev/shm
mount -t devpts -o nosuid,noexec,mode=620,ptmxmode=666 devpts dev/pts
if [ -z "$shm" ]; then
	mount -t tmpfs -o $shm_options tmpfs dev/shm
elif [ "$image" ]; then
	mount -o bind /dev/shm dev/shm
fi
ip link set lo up
[ "$network" ] && {
	# Says that it is up as soon as it is, with its address. Clients of published ports
	# wait for that.
	echo 1 > /proc/sys/net/ipv4/conf/eth0/arp_notify
	ip addr add 10.0.2.15/24 dev eth0
	ip link set eth0 mtu 15000 up
	ip route add default via 10.0.2.2
}

# The rest deals with paths of the image, which must be followed with the image
# as the root. Its own shell, if it has one, is not involved.
mkdir dev/.unkernel-aot
mount -o bind $own dev/.unkernel-aot
ln $box $own/busybox
[ "$shares" ] && ln $(readlink -f /usr/bin/kwbox) $own/kwbox
chroot . /dev/.unkernel-aot/busybox sh /dev/.unkernel-aot/prepare || fail "the root file system cannot be prepared"
umount dev/.unkernel-aot
rmdir dev/.unkernel-aot
{
	read -r uid
	read -r gid
	read -r groups
	IFS= read -r home
	IFS= read -r dir
} < $own/resolved

# Each stream has a connection to a port of the host, and a process that copies.
# The program itself gets pipes, which it can open again by /dev/stdout.
port() {
	# The host can make a snapshot at any time, which interrupts this.
	until /usr/bin/kwbox vsock connect $1 2> $own/why$1; do
		grep -q "connect: Interrupted" $own/why$1 || {
			cat $own/why$1 >&2
			return 1
		}
	done
}
in=/dev/null out= err=
if [ "$terminal" ]; then
	# Then the console is all three, for a session of its own.
	chown "$uid" /dev/hvc0
else
	mkfifo $own/in $own/out $own/err
	chown "$uid" $own/in $own/out $own/err
	[ "$stdin" ] && {
		in=$own/in
		port 1 < /dev/null > $in &
	}
	port 2 < $own/out > /dev/null &
	out=$!
	port 3 < $own/err > /dev/null &
	err=$!
fi

# The program gets
# - a process namespace, so that whatever it leaves running ends with it, and
#   the pipes are closed;
# - a mount namespace, in which the image is the real root and not just a chroot.
#   There, for example, user namespaces would not work.
ids="-S $uid -G $gid"
as=
[ "$groups" ] && {
	# `nsenter` can only set one group. `su` sets all that a user of our own has, who is
	# still root. `start` takes these files away again.
	ids="-S $uid"
	echo "root:x:0:$gid:::" > $own/passwd
	for id in $groups; do echo "$id:x:$id:root"; done > $own/group
	mount -o bind $own/passwd /etc/passwd
	mount -o bind $own/group /etc/group
	as="su -p -s $box -- root"
}
export image own box root groups ids home dir in
$as unshare -m -p -f sh $own/start < /dev/null > /dev/null 2>&1
c=$?
[ "$terminal" ] || wait $out $err
[ "$layer" ] && {
	# Before the host hears that the program has ended. This fails if something could not be
	# written.
	echo $c > $upper/last && fsync $upper/last && sync && mount -o remount,ro $upper ||
		fail "the layer cannot be written"
}
echo $c | port 4 > /dev/null
poweroff -f

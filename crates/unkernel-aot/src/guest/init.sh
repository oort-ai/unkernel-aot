#!/bin/busybox sh
# The guest's init for `Command`: sets the root file system up, runs the program
# in it, and writes the results to a disk.

export PATH=/bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
echo 0 > /proc/sys/kernel/printk
fail() {
	echo "unkernel-aot: $*" > /dev/hvc0
	poweroff -f
}

own=/.unkernel-aot box=/bin/busybox
. $own/config

if [ "$image" ]; then
	root=$own/root lower=$own/image upper=$own/upper
	mkdir -p $root $lower $upper
	mount -t erofs -o ro /dev/wdb $lower || fail "the image cannot be mounted"
	mount -t tmpfs -o mode=755 tmpfs $upper
	mkdir $upper/files $upper/work
	# The merged root directory gets its owner and mode from here.
	chmod $(stat -c %a $lower) $upper/files
	chown $(stat -c %u:%g $lower) $upper/files
	mount -t overlay -o lowerdir=$lower,upperdir=$upper/files,workdir=$upper/work overlay $root ||
		fail "the overlay cannot be mounted"
	cd $root
	mkdir -p dev proc sys
	mount -t devtmpfs devtmpfs dev
else
	root=/
	cd /
	mkdir -p run root tmp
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
mount -t tmpfs -o nosuid,nodev,mode=1777 tmpfs dev/shm
ip link set lo up

# The rest deals with paths of the image, which must be followed with the image
# as the root. Its own shell, if it has one, is not involved.
mkdir dev/.unkernel-aot
mount -o bind $own dev/.unkernel-aot
ln $box $own/busybox
chroot . /dev/.unkernel-aot/busybox sh /dev/.unkernel-aot/prepare || fail "the root file system cannot be prepared"
umount dev/.unkernel-aot
rmdir dev/.unkernel-aot
{
	read -r uid
	read -r gid
	IFS= read -r home
	IFS= read -r dir
} < $own/resolved

# The program writes to pipes, not to files, which `> /dev/stdout` would truncate.
o=$own/stdout e=$own/stderr d=/dev/wda b=4096
mkfifo $o.pipe $e.pipe
chown "$uid" $own/stdin $o.pipe $e.pipe
cat $o.pipe > $o &
cat $e.pipe > $e &

# The program gets
# - a process namespace, so that whatever it leaves running ends with it, and
#   the pipes are closed;
# - a mount namespace, in which the image is the real root and not just a chroot.
#   There, for example, user namespaces would not work.
export image own box root uid gid home dir
unshare -m -p -f sh $own/start < $own/stdin > $o.pipe 2> $e.pipe
c=$?
wait

o_len=$(stat -c %s $o) e_len=$(stat -c %s $e)
dd if=$o of=$d bs=$b seek=1 conv=sync 2> /dev/null &&
	dd if=$e of=$d bs=$b seek=$((1 + (o_len + b - 1) / b)) conv=sync 2> /dev/null &&
	sync &&
	echo "UKAOT1 $c $o_len $e_len" | dd of=$d bs=$b conv=sync 2> /dev/null &&
	sync
poweroff -f

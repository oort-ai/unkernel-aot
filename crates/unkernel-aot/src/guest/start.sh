# The first process of the program's namespaces. See `init`.

umask 022
. $own/config
[ "$groups" ] && umount /etc/passwd && umount /etc/group
cd $root
mount -t proc -o nosuid,nodev,noexec proc proc
[ "$image" ] && mount --move . /
# Only the program has the pipes open, so that it alone decides when they close.
# This shell's own words, such as "Terminated", do not get there either.
session=
if [ "$terminal" ]; then
	session="setsid -c $box"
	(run <> dev/hvc0 >&0 2>&0)
else
	(run < $in > $own/out 2> $own/err)
fi
exit $?

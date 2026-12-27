# The first process of the program's namespaces. See `init`.

. $own/config
[ "$groups" ] && umount /etc/passwd && umount /etc/group
cd $root
mount -t proc -o nosuid,nodev,noexec proc proc
[ "$image" ] && mount --move . /
# Only the program has the pipes open, so that it alone decides when they close.
# This shell's own words, such as "Terminated", do not get there either.
(run < $in > $own/out 2> $own/err)
exit $?

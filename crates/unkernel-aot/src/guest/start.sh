# The first process of the program's namespaces. See `init`.

. $own/config
# What the shell says about the program, such as "Terminated", is not its output.
exec 3>&2 2> /dev/null
cd $root
mount -t proc -o nosuid,nodev,noexec proc proc
[ "$image" ] && mount --move . /
(run 2>&3 3>&-)
exit $?

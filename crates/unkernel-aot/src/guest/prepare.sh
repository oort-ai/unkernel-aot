# Runs with the program's root as its root. Adds the caller's files, and finds
# out who runs the program, and where. Uses no program of the image.

own=/dev/.unkernel-aot box=/dev/.unkernel-aot/busybox
umask 022
fail() {
	echo "unkernel-aot: $*" > /dev/hvc0
	exit 1
}
put() {
	[ -d "$2" ] && fail "there is a directory at $2"
	$box mkdir -p "${2%/*}/" && $box rm -f "$2" && $box cp -p $own/files/$1 "$2" || fail "cannot add $2"
}
share() {
	$box mkdir -p "$2"
	# See `port` in `init`.
	until $own/kwbox 9p "$1:$uid:$gid" "$2" $3 2> $own/why; do
		$box grep -q "Interrupted" $own/why ||
			fail "cannot share a directory at $2: $($box cat $own/why)"
	done
}
. $own/config

[ -s /etc/hosts ] || {
	$box mkdir -p /etc
	echo "127.0.0.1 localhost" > /etc/hosts
	echo "::1 localhost" >> /etc/hosts
}
[ "$network" ] && {
	# It may be a link to something that is not there.
	$box rm -f /etc/resolv.conf
	echo "nameserver 10.0.2.3" > /etc/resolv.conf
}
put_files

is_number() {
	case $1 in '' | *[!0-9]*) return 1 ;; esac
}
u=${user%%:*} uid= gid= home=/ member= groups=
[ "$u" ] || u=0
if [ -r /etc/passwd ]; then
	while IFS=: read -r name _ id group _ dir _ || [ "$name" ]; do
		if [ "$name" = "$u" ] || [ "$id" = "$u" ]; then
			uid=$id gid=$group home=${dir:-/} member=$name
			break
		fi
	done < /etc/passwd
fi
if [ -z "$uid" ]; then
	is_number "$u" || fail "the guest has no user $u"
	uid=$u gid=0
fi
case $user in
*:?*)
	g=${user#*:} gid=
	if [ -r /etc/group ]; then
		while IFS=: read -r name _ id _ || [ "$name" ]; do
			if [ "$name" = "$g" ] || [ "$id" = "$g" ]; then
				gid=$id
				break
			fi
		done < /etc/group
	fi
	if [ -z "$gid" ]; then
		is_number "$g" || fail "the guest has no group $g"
		gid=$g
	fi
	;;
*)
	# As with Docker, only without a group of the caller's.
	if [ "$member" ] && [ -r /etc/group ]; then
		while IFS=: read -r _ _ id members || [ "$id" ]; do
			case ,$members, in
			*,"$member",*) is_number "$id" && groups="$groups $id" ;;
			esac
		done < /etc/group
	fi
	# What `su` can set, with the user's own.
	set -- $groups
	[ $# -le 31 ] || fail "the user $member is in more than 31 groups"
	;;
esac

mount_shares

$box mkdir -p "/$cwd" && cd "/$cwd" || fail "cannot change to the directory $cwd"
{
	echo "$uid"
	echo "$gid"
	echo $groups
	echo "$home"
	pwd -P
} > $own/resolved

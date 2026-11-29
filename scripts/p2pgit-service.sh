#!/bin/sh
set -eu

usage() {
    echo "Usage: $0 {install|remove|start|stop|status} {registry|daemon} CONFIG BINARY" >&2
    exit 2
}

[ "$#" -eq 4 ] || usage
action=$1
kind=$2
config=$3
binary=$4
case "$kind" in registry|daemon) ;; *) usage ;; esac

name="p2pgit-$kind"
if [ "$(uname -s)" = Darwin ]; then
    manager=launchd
    unit="$HOME/Library/LaunchAgents/org.p2pgit.$kind.plist"
    domain="gui/$(id -u)"
else
    manager=systemd
    unit="$HOME/.config/systemd/user/$name.service"
fi

case "$action:$manager" in
    install:systemd)
        mkdir -p "$(dirname "$unit")"
        "$binary" service unit --config "$config" --binary "$binary" --format systemd --output "$unit"
        systemctl --user daemon-reload
        systemctl --user enable "$name.service"
        if systemctl --user is-active --quiet "$name.service"; then
            systemctl --user restart "$name.service"
        else
            systemctl --user start "$name.service"
        fi
        ;;
    install:launchd)
        mkdir -p "$(dirname "$unit")"
        "$binary" service unit --config "$config" --binary "$binary" --format launchd --output "$unit"
        if launchctl print "$domain/$name" >/dev/null 2>&1; then
            launchctl bootout "$domain/$name"
        fi
        launchctl bootstrap "$domain" "$unit"
        ;;
    remove:systemd)
        if systemctl --user is-active --quiet "$name.service"; then
            systemctl --user stop "$name.service"
        fi
        if systemctl --user is-enabled --quiet "$name.service"; then
            systemctl --user disable "$name.service"
        fi
        rm -f "$unit"
        systemctl --user daemon-reload
        ;;
    remove:launchd)
        if launchctl print "$domain/$name" >/dev/null 2>&1; then
            launchctl bootout "$domain/$name"
        fi
        rm -f "$unit"
        ;;
    start:systemd) systemctl --user start "$name.service" ;;
    stop:systemd) systemctl --user stop "$name.service" ;;
    status:systemd) systemctl --user status "$name.service" ;;
    start:launchd)
        if launchctl print "$domain/$name" >/dev/null 2>&1; then
            launchctl kickstart -k "$domain/$name"
        else
            launchctl bootstrap "$domain" "$unit"
        fi
        ;;
    stop:launchd) launchctl bootout "$domain/$name" ;;
    status:launchd) launchctl print "$domain/$name" ;;
    *) usage ;;
esac

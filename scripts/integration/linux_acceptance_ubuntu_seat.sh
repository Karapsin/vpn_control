#!/bin/bash
# Only for an assigned, fresh Ubuntu KVM guest, after the install transaction is recorded.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
test "$#" = 1
test "$(id -un)" = vpnfixture
test "$(cat /proc/sys/kernel/random/boot_id)" = "$1"
test "$(systemd-detect-virt --vm)" = kvm
grep -qx 'ID=ubuntu' /etc/os-release
grep -qx 'VERSION_ID="24.04"' /etc/os-release
test "$(cat /sys/bus/pci/devices/0000:00:01.0/vendor)" = 0x1234
test "$(cat /sys/bus/pci/devices/0000:00:01.0/device)" = 0x1111
test ! -e /tmp/.X11-unix/X0
test ! -e /etc/lightdm/lightdm.conf.d/60-acceptance.conf
test ! -e "$HOME/.config/openbox/rc.xml"
test ! -e seat
mkdir seat
cd seat
packages=(
    "linux-modules-extra-$(uname -r)" lightdm lightdm-gtk-greeter
    xserver-xorg-core xserver-xorg-video-fbdev xserver-xorg-input-libinput
    dbus-x11 openbox xdotool xauth x11-utils x11-xserver-utils xvfb xclip
    imagemagick tesseract-ocr tesseract-ocr-eng trayer libayatana-appindicator3-1
    libdbusmenu-gtk3-4 libgl1-mesa-dri libnotify-bin policykit-1-gnome
    fontconfig fonts-dejavu-core fonts-noto-core fonts-noto-cjk
    desktop-file-utils python3-xdg python3-dbus python3-gi python3-xlib
    python3-dnspython python3-h2 ca-certificates curl iproute2 libcap2-bin openssl
    openjdk-17-jdk pkexec polkitd qrencode netcat-openbsd tcpdump openssh-server openssh-client
)
printf '%s\n' "${packages[@]}" > requested
sudo -n env DEBIAN_FRONTEND=noninteractive apt-get -s --no-install-recommends install "${packages[@]}" > simulation
if grep -Eq '^(Remv |Inst vpn-control )' simulation; then exit 1; fi
sudo -n env DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends install "${packages[@]}" > installation 2>&1
dpkg-query -W "${packages[@]}" > versions
dpkg --audit > audit
test ! -s audit
# The minimal seat needs fonts for both characters in D12's location name.
for codepoint in 6771 4EAC; do
    matches=$(fc-list ":charset=$codepoint" -f '%{file}\n')
    covered=
    while IFS= read -r font; do
        if [[ $font == /usr/share/fonts/* && -f $font && -r $font ]]; then
            covered=$font
            break
        fi
    done <<< "$matches"
    test -n "$covered"
    printf 'U+%s %s\n' "$codepoint" "$covered"
done >> installation
command -v keytool pkttyagent trayer xdotool tesseract > binaries
python3 -IB -c 'import dbus, dns, gi, h2, xdg, Xlib'
if ! getent passwd vpendpoint >/dev/null; then
    sudo -n useradd --uid 1001 --no-create-home --shell /usr/sbin/nologin vpendpoint
fi
test "$(id -u vpendpoint)" = 1001
sudo -n modprobe bochs
test -e /dev/dri/card0
printf '%s\n' '[Seat:*]' 'autologin-user=vpnfixture' 'autologin-user-timeout=0' \
    'user-session=openbox' 'autologin-session=openbox' 'greeter-session=lightdm-gtk-greeter' |
    sudo -n tee /etc/lightdm/lightdm.conf.d/60-acceptance.conf > login.conf
mkdir -p "$HOME/.config/openbox"
sed '/<keyboard>/a\  <keybind key="W-F11"><action name="Execute"><command>/opt/vpn-control/bin/vpn-control</command></action></keybind>' \
    /etc/xdg/openbox/rc.xml > "$HOME/.config/openbox/rc.xml"
sudo -n systemctl enable ssh.service
systemctl is-enabled ssh.service > ssh-boot
sudo -n systemctl start lightdm
export DISPLAY=:0
for _ in {1..100}; do
    if pgrep -u "$(id -u)" -x openbox >/dev/null && xdpyinfo > display 2> display.err; then
        loginctl list-sessions > sessions
        grep dimensions display
        exit 0
    fi
    sleep 0.2
done
exit 1

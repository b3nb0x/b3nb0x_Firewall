#!/bin/sh
#===============================================================================
# b3nsecu: late_command des Preseeds (laeuft im debian-installer, Zielsystem unter /target)
# Der Live-Installer kopiert das Live-System 1:1 auf die Platte. Darum hier:
# Live-Reste entfernen, Admin-Nutzer sicherstellen, SSH haerten, Erststart vorbereiten.
#===============================================================================
set -e
T=/target

# Live-Reste: Nutzer user/live, sudo ohne Passwort, tty1-Autologin, bekanntes root-Passwort
in-target sh -c 'if id user >/dev/null 2>&1; then userdel -r user 2>/dev/null || userdel user; fi'
rm -f "$T/etc/sudoers.d/live-user"
rm -rf "$T/etc/systemd/system/getty@tty1.service.d"
in-target passwd -l root

# user-setup legt den Preseed-Nutzer nicht an, wenn das Live-Image schon einen Nutzer mitbringt
if ! in-target id b3nsecu >/dev/null 2>&1; then
    # debconf-Wert ist hier oft schon geleert -> aus der Preseed-Datei lesen; nie mit leerem Passwort anlegen
    HASH="$(debconf-get passwd/user-password-crypted || true)"
    [ -n "$HASH" ] || HASH="$(sed -n 's/^d-i passwd\/user-password-crypted password //p' /preseed/b3nsecu-preseed.cfg)"
    [ -n "$HASH" ] || { echo "b3nsecu-late: kein Passwort-Hash gefunden" >&2; exit 1; }
    in-target useradd -m -s /bin/bash -G sudo,adm -p "$HASH" b3nsecu
fi
in-target chage -d 0 b3nsecu    # Standard-Passwort ist oeffentlich -> Wechsel beim ersten Login

# Paketquellen: der Live-Installer hinterlaesst nur die CD (apt-setup/use_mirror wirkt hier nicht)
sed -i '/^deb cdrom:/d' "$T/etc/apt/sources.list"
cat > "$T/etc/apt/sources.list.d/debian.sources" <<'EOF'
Types: deb
URIs: http://deb.debian.org/debian
Suites: trixie trixie-updates
Components: main contrib non-free non-free-firmware
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: http://security.debian.org/debian-security
Suites: trixie-security
Components: main contrib non-free non-free-firmware
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
EOF
in-target apt-get update

# SSH: Passwort- und Root-Login aus (erste Angabe gewinnt), dann sshd installieren (fehlt im Live-Image)
mkdir -p "$T/etc/ssh/sshd_config.d"
printf '%s\n' 'PasswordAuthentication no' 'KbdInteractiveAuthentication no' 'PermitRootLogin no' \
    > "$T/etc/ssh/sshd_config.d/00-b3nsecu-preseed.conf"
in-target sh -c 'dpkg -s openssh-server >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y openssh-server'

# Stack wird beim ersten Boot installiert (im Installer-Chroot laeuft kein systemd)
mkdir -p "$T/opt/b3nsecu"
cp -r /cdrom/b3nsecu/* "$T/opt/b3nsecu/"
chmod +x "$T/opt/b3nsecu/install.sh"
# Bis install.sh den endgueltigen Regelsatz schreibt: nur Antworten + SSH aus privaten Netzen
cp "$T/opt/b3nsecu/b3nsecu-firstboot.nft" "$T/etc/nftables.conf"   # busybox im d-i: kein "install"
chmod 755 "$T/etc/nftables.conf"
in-target sh -c 'dpkg -s nftables >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y nftables'
in-target systemctl enable nftables
cp "$T/opt/b3nsecu/b3nsecu-firstboot.service" "$T/etc/systemd/system/"
in-target systemctl enable b3nsecu-firstboot.service

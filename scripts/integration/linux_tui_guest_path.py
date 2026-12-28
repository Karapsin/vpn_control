"""Fixed command lookup for Linux terminal guest recipes."""
# command -v returns the first matching spelling. Fedora and Arch may alias
# /usr/sbin to /usr/bin, while receipts intentionally require /usr/bin tools.
GUEST_PATH = "/usr/bin:/usr/sbin:/bin:/sbin"

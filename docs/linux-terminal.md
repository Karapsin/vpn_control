# VPN Control in a Linux terminal

The Linux desktop package includes a full-screen terminal interface. Open a
terminal on the Linux machine, or connect over SSH with a terminal allocated.
You can run it without a graphical session.

```bash
vpn-control tui
vpn-control tui --help
vpn-control --state-dir "$HOME/work vpn" tui
```

If the launcher is outside your shell's search path, use
`/opt/vpn-control/bin/vpn-control` in place of `vpn-control`. For a remote
command, use `ssh -t user@host vpn-control tui`. The workspace and all files
in the picker are on the machine running VPN Control.

## Start and stop a connection

Opening the terminal connects to your workspace's controller. If necessary,
it starts a controller with the VPN off. You can have several terminals and
the graphical window open at once. Run them under the same account with the
same state directory to share the connection.

1. In **Profile**, choose a subscription or **Saved Locations**. You can
   choose **All subscriptions** when you have at least two subscriptions.
2. In **Locations**, select a server. Open a row to check its latency,
   see its details or edit a saved location. Subscription locations are
   read-only. To add or edit a subscription or saved location, paste the
   details, open a file or choose a QR image.
3. In **Main**, choose **Connect** or **Find Best Location**. Compare the
   active and selected locations here. If a change requires a restart,
   choose **Restart Now** when you can briefly interrupt traffic.
4. Use **Stats** for session information and the last 200 log entries.
   Open **Operations** to follow progress, view a result, or cancel a
   running job that supports cancellation.

Open a subscription in **Profile** and choose **Use this source** to switch
to it. **Refresh subscription** updates just that row and leaves your
selection alone. On the **Profile** tab, **Refresh Active** updates the
active selection and **Refresh All** updates every saved subscription.

To save another copy of a diagnostics report that the controller still
holds, open **Operations**, select the completed `diagnostics.export` job
and choose **Export Diagnostics**. Pick a new filename. This saves the
original report. To capture current activity, choose **Export Diagnostics**
from a primary tab.

**Exit**, `q` and `Ctrl+C` leave the controller running. Closing SSH also leaves
an active connection running. Choose **Disconnect** to stop the connection.
To stop the controller as well, choose **Actions → Stop the controller and
disconnect** and confirm. A service manager may restart a supervised
controller. See [running a Linux headless service](linux-headless-service.md).

## Use the keyboard or mouse

| Task | Keyboard | Mouse |
| --- | --- | --- |
| Change primary tabs | `1` through `5` | Click a tab |
| Move between controls | `Tab`, `Shift+Tab` or arrows | Click a control |
| Scroll a list or dialog | `Page Up`, `Page Down` | Roll the wheel or use the scroll arrows |
| Activate, select or toggle | `Enter` or `Space` | Click the button or row |
| Browse actions | `Ctrl+P` | Click **Actions** |
| Filter a list | `/` | Click **Search** |
| Open help | `?` | Click **Help** |
| Return | `Esc` | Click **Back**, **Cancel** or **Close** |
| Detach | `q` or `Ctrl+C` | Click **Exit** |

Type or paste free text into the focused field. Printable shortcuts become
ordinary text there. Use `Ctrl+U` to clear the field and `Tab` to move out.
For long values, press `Home` or `End` or click **|◀** or **▶|** to reach
either end. The inner arrows page through the text. In a private field,
click **Show private data** to make the value and these controls visible.
Click **Hide private data** when you finish. If scrolling moves a focused
action offscreen, the first press of `Enter` brings it back into view.
Press `Enter` again to activate it.

The file browser accepts a path or lets you click through directories. Use
**Parent directory** to go up, `~` for your home directory and `./` for the
launch directory. For long file and direct domain lists, use the **◀**
and **▶** buttons beside the item range to change pages. You can also
search across pages. Choose an unused name for exports. Keep exported
configurations and QR images private. Reveal masked fields only when your
screen is private.

Use a UTF-8 terminal with a font covering your language. The interface uses
xterm mouse tracking with SGR coordinates, bracketed paste, an alternate
screen and 24-bit colors. Keyboard navigation works when the terminal or
multiplexer does not forward mouse events. To select text for copying while
mouse reporting is active, hold `Shift` and drag in xterm. Other emulators
and multiplexers can have their own selection shortcuts. On Linux, `Ctrl+Z`
suspends the interface and `fg` resumes it.

## Configure and update

Open **Additional settings** to choose VPN or proxy-only mode, configure
DNS and [SSH Routing](ssh-routing.md), import a private key, set validation
and refresh preferences, change the language or choose **Start on Login**.
Run `vpn-control settings show autostart` to check the login setting from
another terminal. Importing ordinary connection settings leaves it unchanged.

In **Subscription Auto-Refresh**, choose **Custom interval** to enter hours
or use the buttons to add or subtract a day, an hour or a minute. The
minimum interval is five minutes. Switching to hourly refresh or turning
it off keeps your custom interval for later.

The **Rules** tab manages direct domains, TCP fallback and rule import or
export. When you import Android rules, the desktop applies supported rules
and warns you if it skipped per-app assignments.
**Capabilities** describes supported commands and features.
It cannot confirm that this machine has VPN privileges.

**Update** lets you check for a release, download it and install it in
separate steps. Installation can briefly disconnect traffic. The terminal
returns to normal input for system authorization. Enter a password only
at the system prompt. If another client replaces the download, check the
new version and confirm it separately. The installer may close the interface.
Reopen `vpn-control tui` and choose **Update → Update status** to check the result.

If another client saves a conflicting change, reopen the editor and review
the latest values before saving. If you lose contact during a request,
check **Operations** for the original result before deciding whether to
try again.

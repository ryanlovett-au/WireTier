# Failover: primary and standby nodes

WireTier can run as a pair. The **primary** runs ZeroTier and serves users. The **standby** holds a copy that is refreshed every minute and stays idle until you promote it.

Both nodes hold the same ZeroTier controller identity, because network IDs are derived from it. The rule everything here protects is that **ZeroTier runs on only one node at a time**.

> Tested end to end on Ubuntu 26.04 virtual machines (ZeroTier 1.16, MySQL, PHP 8.5): setup, replication, planned switchover, emergency promotion and the return of a failed primary, with real devices passing traffic across each failover and with both nodes running unattended under cron. On production servers (Laravel Forge), a promotion and a one-click switchover back have been run, on 24 December 2026. An emergency failover has not been tried there. Run the switchover drill below periodically.

## How it works

| | Primary | Standby |
|---|---|---|
| ZeroTier service | Running | Stopped |
| Database | MySQL | Local SQLite (holds one sign-in, nothing else) |
| Serves | The whole app | Sign-in and the High Availability page only |
| `/up` health check | `200 OK` | `503 STANDBY` |

- **Every minute** the primary sends the standby its ZeroTier working files (identity, auth token, networks and members).
- **Every 5 minutes** (`WIRETIER_NODE_DUMP_MINUTES`) it also sends a `mysqldump` of the WireTier database.
- The standby checks each copy before keeping it: expected files only, a valid identity, and every JSON file parses. A bad copy is rejected and the last good one is kept, along with the three before it.
- **Promotion** imports the latest dump into the standby's MySQL, installs the ZeroTier files, starts ZeroTier and switches the app to MySQL.
- ZeroTier is disabled from starting at boot on both nodes. WireTier starts it, once a minute, only on the node whose role is primary.

Devices find the controller by its ZeroTier address, not its IP, so nothing on the devices changes when the controller moves.

What the tests showed about devices:

- Devices already on a network kept passing traffic with no loss while no controller was running at all (measured for about two minutes at a time), and through both kinds of failover. A device restarted during that time rejoined from its cached settings.
- What stops while no controller is running is control: joining, authorising, revoking and changing settings. Those worked again as soon as the other node was promoted, including for a device that had never joined before.
- Longer outages were not tested. Do not assume devices carry on indefinitely without a controller.

## What you need

On both machines:

- Linux with systemd, ZeroTier installed from the package, and the same ZeroTier version.
- WireTier installed and working, at the same version, each with its own local MySQL (migrated) and the scheduler running (`* * * * * php artisan schedule:run`).
- **The same `APP_KEY`** in `.env`. Setup refuses to continue if they differ, because the stored controller tokens could not be decrypted on the other node.
- SSH from each node to the other (port 22 by default), and clocks kept in step with NTP.
- `sudo`, `runuser` and the PHP CLI, which a normal install already has.

## Setting it up

The High Availability page walks through these steps and shows each command ready to copy, with your paths and addresses filled in. It ticks each step off as it detects it is done.

**1. On the machine that is the controller today (A), as root:**

```bash
sudo bash /var/www/wiretier/bin/wiretier-node install --peer ADDRESS-OF-B
```

This makes A the primary. It prints a **standby sign-in** for A; store it. You need it to sign in to A while A is on standby.

**2. In WireTier on A**, open **High Availability**. Enter the address B should use to reach A over SSH and click **Generate command**.

**3. On B, as root**, paste the command. It looks like:

```bash
sudo bash /var/www/wiretier/bin/wiretier-node pair PAIRING-STRING
```

This makes B the standby, stops ZeroTier on it, and prints B's own standby sign-in. Store that too.

**4. Back on A**, click **Check other node**. Within a minute or two the page shows a copy delivered.

The pairing command is written with this machine's folder. If WireTier is in a different folder on B, change the path before running it.

The other node's address is set by these root commands, not from the web page, on purpose: whoever sets it decides where the controller's private identity is copied. To change it later, run `sudo wiretier-node set-peer NEW-ADDRESS` as root.

## Zero-downtime deploys and upgrades

With release-based deploys (Laravel Forge zero downtime, Envoyer, Deployer) the code runs from `releases/N` behind a `current` link, and old releases are deleted. WireTier allows for that:

- Every command the page shows goes through `current`, never a release folder, and the root helper records the `current` path.
- The role, the copy inbox and the standby sign-in database all live under `storage/app/node`, which those deploys share between releases.
- Deploying to a standby is safe. A deploy runs `config:cache`, which on a standby records the standby's settings; the main database, session, cache and queue settings are recorded beside them, and the node's role decides which are used.

The root helper at `/usr/local/sbin/wiretier-node` is a copy, so a deploy does not update it. When a new release ships a newer helper, the High Availability page says so and shows the command. On each node, as root:

```bash
sudo bash /path/to/wiretier/current/bin/wiretier-node update
```

It installs the new helper and records where WireTier lives. The role, the other node's address and the keys stay as they are, and ZeroTier is not touched.

## ZeroTier versions

Both nodes must run the same ZeroTier version, because the standby takes over the primary's controller files exactly as they are. Each node reports its version, the High Availability page shows both, and the primary compares them every minute. When they differ it emails every system admin (verified members of the admin team) and shows a warning on the page. The email is sent once for each mismatch found, not every minute, and again if the versions change and still differ.

Upgrade ZeroTier on the standby first, then switch over and upgrade the other node.

## Alerts

Both nodes check for problems every minute and email every system admin (verified members of the admin team) about one that lasts five minutes. Another email follows once it has been gone for five minutes, or a reminder each day until then.

| From | What it reports |
|---|---|
| The primary | The standby can't be reached or is not on standby, its scheduler has stopped, no copy delivered for ten minutes, or ZeroTier won't start on the primary |
| The standby | The primary can't be reached, its ZeroTier is stopped, no copy received for ten minutes, or neither node is the primary |

- The standby sends its own emails, so **its mail settings in `.env` must work**. It has no user accounts, so the primary shares the admins' addresses with it (up to ten).
- A node can't report its own scheduler stopping, since the scheduler runs these checks. The other node notices.
- If both servers, or their network, are down at once, nothing can send an email. An outside uptime check on `/up` covers that.

## The scheduler on both nodes

The scheduler must run on **both** nodes, the standby included. A standby without one can still be promoted, but it would then send no copies and would not start ZeroTier after a reboot.

Each node records when its scheduler last ran, and the High Availability page shows the time for both. After five minutes of silence, or if it has never run:

- a node warns on its own page, with the crontab line to add
- the primary warns that the standby's scheduler has stopped
- the promote dialog warns too, but does not stop you: in an emergency, promote first and turn the scheduler on afterwards

Commands run by hand do not count. The time comes from the other machine's clock, so keep both in step with NTP. After an upgrade, the warning can show for the standby until it runs the same WireTier version.

## Load balancer

Point the load balancer's health check at `/up` on each node. Users reach whichever node answers `200`.

- Only the web app goes through the load balancer. ZeroTier traffic does not.
- Reach a standby directly (its own host name or IP), since the load balancer will not route to it.
- Behind a load balancer the app must be told to trust it, or rate limits and audit-log addresses will all show the balancer's IP. Set `trustProxies` in `bootstrap/app.php` for your balancer.

## Planned switchover

Use this for maintenance, and as the regular drill. Nothing is lost.

1. On the primary: **High Availability > Switch over**, and enter your password.
2. Sign in on the other node with your normal account and check a network's member list.

The primary does the rest, in this order:

1. It checks that the other node is ready: reachable, on standby, its scheduler running, and the same ZeroTier version and helper version on both. If not, it says why and changes nothing.
2. It stops ZeroTier, sends a final copy and steps down.
3. It asks the other node to promote itself. That node makes its own checks and refuses while ZeroTier runs here.
4. If the other node answers that it could not, this node checks that ZeroTier is stopped there and takes the role back.

**If no answer comes back**, this node does not guess. It watches the other node for a minute and, if it does not see it running as primary, stays on standby and says so. Check the other node, and promote whichever one should run. Starting ZeroTier on a guess could put two copies of the controller live at once.

The switchover runs in its own process, so closing the page or a web server timeout does not cut it off. From a terminal on the primary, as the web user: `php artisan node:switch-over`.

To do it by hand instead, use **Switch to standby** on the primary and then **Promote to primary** on the other node. No controller runs between the two steps.

Its first run on production servers left about ten seconds without a controller. The failure paths (the other node refusing, or not answering) have been covered by automated tests only.

## Emergency failover

The primary has failed.

1. Make sure it is really down: powered off, or ZeroTier stopped on it. If you cannot be sure, power it off.
2. On the standby, check the age of the last copy on the High Availability page. Changes made on the primary after that time are lost.
3. Click **Promote to primary**. If the standby cannot reach the old primary it asks you to confirm that it is not running.

**WireTier cannot tell a dead primary from one it merely cannot reach.** That is why it asks. If you promote while the old primary is still running, two copies of the controller are live until they can see each other again.

## After a reboot

ZeroTier does not start at boot. The scheduler starts it on the primary at the next full minute, so after the primary reboots the controller is back roughly a minute after the machine is. Devices already connected are unaffected in the meantime.

Only one failover operation runs at a time on a node. A step-down or promotion waits for a copy already under way (up to `WIRETIER_NODE_LOCK_WAIT` seconds, default 90), and the scheduled copy and role check skip a run while a role change is in progress.

## Bringing the old primary back

When the old primary returns and can reach the new one, it sees that the other node was promoted more recently, stops ZeroTier, and switches itself to standby. The page shows a notice saying it stepped down. It then receives copies like any standby.

If it comes back while still cut off from the new primary, it does not know it was replaced and will start ZeroTier. Keep it powered off, or disconnected, until the link between the nodes is restored.

## What is copied

From ZeroTier's working directory (`/var/lib/zerotier-one`): `identity.secret`, `identity.public`, `authtoken.secret`, `controller.d`, `networks.d`, `moons.d`, `local.conf` and `planet`, where they exist.

From MySQL: every table except sessions, cache and queues.

Not copied: `.env`, the application code, and Redis. After a failover users sign in again.

## Security notes

- WireTier never runs as root. Root work goes through `/usr/local/sbin/wiretier-node`, which the web user may run only with a fixed list of commands (see `/etc/sudoers.d/wiretier-node`).
- The nodes talk only over SSH, as a dedicated `wiretier-sync` account whose key is limited to three requests: report status, receive a copy, and promote itself. A node refuses the last two while it runs ZeroTier, and refuses to promote while the other node does. Each node pins the other's SSH host key.
- **The standby holds a full copy of every secret**, including the controller identity. Protect it exactly as you protect the primary.
- The standby sign-in is a single account that can promote the node, so treat its password like a root password. `sudo -u www-data php artisan node:init --reset-operator` issues a new one, and turns two-factor off.
- Add two-factor to it with `sudo -u www-data php artisan node:two-factor`, on each machine: the two sign-ins are separate. It shows a code to scan and prints recovery codes. Without the app or a recovery code, `--reset-operator` gets you back in, so a lost phone can't stop an emergency promotion as long as you can reach the server's terminal.
- After three wrong attempts within an hour on a standby (password or two-factor code), the standby emails every system admin within about a minute, at most once an hour, whether or not the primary is up. The primary also records it in the main audit log.
- Sign-ins and failed attempts on a standby are written to that machine's `storage/logs/laravel.log`, since its audit log is separate from the main one.
- Promoting and stepping down both ask for the signed-in user's password and are recorded in the audit log (`node.promoted`, `node.demoted`, `node.fenced`).
- Back up `identity.secret` somewhere offline as well. If both nodes are lost, it is the one file that cannot be recreated.

## Commands

| Command | Run as | Purpose |
|---|---|---|
| `wiretier-node install --peer HOST` | root | Make this machine the primary |
| `wiretier-node pair STRING` | root | Make this machine the standby |
| `wiretier-node set-peer HOST [PORT]` | root | Change the other node's address |
| `bin/wiretier-node update` (from WireTier's folder) | root | Refresh the root helper after an upgrade |
| `wiretier-node status` | root | ZeroTier state and the age of the copy held |
| `php artisan node:switch-over` | web user, on the primary | Hand over to the other node |
| `php artisan node:promote` | web user, on the standby | Make this node the primary (refuses if the other node can't be reached) |
| `php artisan node:replicate --dump` | web user | Send a copy now, with a fresh database dump |
| `php artisan node:watch` | web user | Run the once-a-minute role check now |
| `php artisan node:two-factor` | web user | Add two-factor to the standby sign-in (`--disable` turns it off) |
| `php artisan node:init --reset-operator` | web user | New password for the standby sign-in |

## Troubleshooting

- **"The node helper is not responding"**: run `sudo -u www-data sudo -n /usr/local/sbin/wiretier-node status`. If it asks for a password, `/etc/sudoers.d/wiretier-node` is missing or names a different web user; run the install command again.
- **"Other node unreachable"**: from this node, as root, `ssh -i /etc/wiretier/id_ed25519 -o UserKnownHostsFile=/etc/wiretier/known_hosts wiretier-sync@OTHER status`. A host key error means the other machine was rebuilt; run `wiretier-node set-peer` to record it afresh.
- **No copies arriving**: check "Scheduler last ran" on the primary's page, then run `php artisan node:replicate --dump` there and read the message.
- **Promotion says there is no database dump yet**: the first dump goes out within five minutes of setup, or at once with `php artisan node:replicate --dump` on the primary.
- **A promotion needs undoing by hand**: the ZeroTier files it replaced are kept in `/var/lib/wiretier-node/replaced-*.tgz`.

# Alerts

The tables below list every alert that the service can send, with its headline as Slack shows it, what it means, and what to do. The names in the headlines are examples.

Run the commands on this page, such as `accept` and `validate`, in `osk-dns-watcher/deploy`, as in `./osk-dns-watcher accept <alert id>`. See [The command in deploy](config.md#the-command-in-deploy) in config.md.

## How an alert looks

A message has five parts, in this order:

1. The headline.
2. A block that shows what the file expects under `expected`, what the servers give under `now`, and which servers gave it under `seen at`. A server that gives the same value later sends no message, but the alert keeps it, and a later message names it under `seen at`.
3. The times.
4. What to do.
5. The alert number: `alert <n>`. When `accept` can act on the alert, the line also holds the command to copy: `./osk-dns-watcher accept <n>`. An end message shows the number only. A notice (`TEST`, `DOWN`, `CHANGED`) has no number.

The [README](../README.md) shows a full message.

The times say when the service first saw the problem and when a check of the same set was last OK. A check is OK when no alert of the set is open and every nameserver answered. A nameserver address that this machine has no route to does not count. `no clean check before` means that no check of the set was OK since the service made its state folder. The two alerts about the whole domain have their own time. For the alert about the expectations file, it is the last read that gave a valid file. For the alert about a changed zone, it is the last check of the serial that saw no move.

The headline starts with an emoji and the severity:

| Start of the headline | Severity |
|---|---|
| 🚨 **CRITICAL** | critical |
| 🔴 **HIGH** | high |
| 🟠 **MEDIUM** | medium |
| 🟡 **LOW** | low |

Later messages of the same alert add words after the severity:

- `, changed again` when the servers show a value that the alert did not show before, or when the severity or the expected line changed. The alert about an authority and the alert about a wildcard certificate also send it for each certificate that they did not tell before, a renewal too. A server that shows a value that the alert already shows adds no message.
- `, raised from <severity>` when the severity goes up.
- `, still open` for a reminder. Reminders come only when the config sets `remind`.

The end message of an alert starts with ✅ **RESOLVED** or ⚠️ **CHECK**. See [How an alert ends](#how-an-alert-ends).

A channel gets the messages of an alert when the highest severity of the alert reaches the channel's `min_severity`. A webhook gets the same text in signed JSON, as [Webhooks](config.md#webhooks) in config.md describes. The service sends each emoji as a Slack emoji code, such as `:rotating_light:`, which Slack shows as the emoji.

## Several alerts of one domain

Slack puts the LOW and MEDIUM alerts and the end messages (`RESOLVED`, `CHECK`) of one domain that come within 60 seconds into one message.

- The first message of a domain goes at once. Later ones wait for the end of the 60 seconds, then go as one message.
- The message shows the most severe alert in full. Then it says `and <k> more about <domain>:` and lists each other alert on one line, with its number and the words of a `watch` line. A message lists at most 20.
- A HIGH or CRITICAL alert is never in such a message and never waits. It goes at once, alone, in full.
- A webhook gets each event alone and at once. A notice (`TEST`, `DOWN`, `CHANGED`) never waits.
- Each check still raises its own alert. One cause that changes several sets makes several alerts.

````
and 2 more about `example.com.`:

```
alert 202 open medium check-failing records www.example.com. A
alert 203 open medium check-failing records example.com. MX
```

To see one in full, run `./osk-dns-watcher show` with its number.
````

`./osk-dns-watcher show <alert id>` prints the full Slack text of one alert.

## Delegation and nameservers

| Headline | What it means | What to do |
|---|---|---|
| **CRITICAL** · nameservers of `example.com.` changed at the parent zone | The parent zone delegates your domain to nameservers that the NS line does not allow. | If you did not change them, contact your registrar now. If you did, run `accept`. |
| **CRITICAL** · nameserver addresses of `example.com.` changed at the parent zone | The glue address that the parent zone gives for one of your nameserver hosts differs from its address line. | If you did not change it, contact your registrar now. If you did, edit the address line. |
| **HIGH** · DS of `example.com.` changed at the parent zone | The DS set at the parent zone differs from the DS line, or is gone. The service raises it to **CRITICAL** when the nameservers alert of the domain is open. It then stays **CRITICAL**. | If you did not change your DNSSEC keys, contact your registrar now. If you did, run `accept`. |
| **CRITICAL** · `example.com.` does not exist at the parent zone | The parent zone says that the domain does not exist. | Contact your registrar now. The registration may have expired, been deleted, or been transferred. |
| **MEDIUM** · `example.com. NS` has no expectation and is not checked | The file has no NS line or no DS line, so the service cannot judge that set. | Run `accept` to add the line. If `accept` refuses, add the line by hand. |
| **HIGH** · the zones on the path to `shop.example.com. A` differ from the file | The walk to a name of the file passed a cut that the file does not declare, for example a new subzone. The alert comes also when a declared deeper zone answers, and when the servers behind the cut fail. It comes too when another zone than the expected one serves the name. An outage of the network of this machine gives no new zone alert, and an open one stays with no update. The end message says that the zones match the file again. | If you did not create the zone shown, check the delegations under your domain at your DNS provider now. If you did, run `accept`. If `accept` refuses, add or remove the NS line by hand. An NS line must match the NS set that its zone serves, and the delegation must give the same set. |
| **MEDIUM** · the nameservers of `example.com.` give different answers for `www.example.com. A` | Each nameserver has given its own answer, steadily, for 10 to 50 minutes. The file allows each answer. | Find out why one nameserver answers otherwise. It may be out of date or not yours. |

## Records

| Headline | What it means | What to do |
|---|---|---|
| **HIGH** · `www.example.com. A` changed | A server gives a set that the line does not allow. The alert is **HIGH** for A, AAAA, CNAME, MX, and NS, and **MEDIUM** for the other types. | If you did not make this change, check your DNS provider account now. If you did, run `accept`. |
| **MEDIUM** · a wildcard answers for names under `example.com.` that do not exist | A random name under `example.com.` gets an answer, and the file says `*.example.com. A none`. | If you did not add a wildcard, remove it at your DNS provider and find out who added it. If you did, write its lines by hand. |

## Dangling names

| Headline | What it means | What to do |
|---|---|---|
| **HIGH** · `old.example.net.` does not exist, and an alias in `example.com.` points at it | A CNAME or DNAME of the file points at a name that does not exist. Whoever creates that name receives the traffic of the alias. | Change or remove the alias now. |
| **CRITICAL** · nameserver `ns2.example.net.` of `example.com.` does not exist | The NS line names a host that does not exist. Whoever creates that host can answer for your domain. | Replace the host at your registrar now, or restore it. |
| **CRITICAL** · nameserver `ns2.example.net.` of the subzone `lab.example.com.` does not exist | The NS line of a subzone names a host that does not exist, and the NS line of the domain does not name it. Whoever creates that host can answer for the subzone. When one missing host serves several subzones, the headline lists up to 6 of them, then "and N more". | Replace the host in the NS records of the subzone at your DNS provider now, or restore it. For several subzones, the action says "these subzones". |
| **HIGH** · `mx.example.net.` does not exist, and the mail records of `example.com.` point at it | An MX record, or an SPF include or redirect, names a name that does not exist. Whoever creates that name can receive or send mail as your domain. | Change the MX or SPF record now. |

The service checks only the names outside the domain's own zone, every 5 minutes.

The block of these alerts shows the line of the file that points at the missing name under `record`, where other alerts show `expected`.

## Mail

Each mail record has two headlines, both **MEDIUM**. The first comes for any change, and the second when the record now permits more than the line.

| Record | Any change | When it permits more |
|---|---|---|
| SPF | the SPF record at `example.com.` changed | the SPF record at `example.com.` lets more senders pass than the file |
| DMARC | the DMARC record `_dmarc.example.com.` changed | the DMARC record `_dmarc.example.com.` asks receivers to do less than the file |
| DKIM | the DKIM key `s1._domainkey.example.com.` changed | the DKIM key `s1._domainkey.example.com.` lets another key sign mail |
| MTA-STS record | MTA-STS at `_mta-sts.example.com.` changed | MTA-STS at `_mta-sts.example.com.` protects less than the file |
| MTA-STS policy file | MTA-STS at `mta-sts.example.com.` changed | MTA-STS at `mta-sts.example.com.` protects less than the file |

A message with the second headline has `weaker` lines that say how, for example `p=none in place of p=reject` or `mode testing in place of enforce: senders deliver mail even when the TLS check fails`.

A policy file that arrives but cannot be read as a policy counts as a change. Senders then act as if there were no policy.

For each mail alert, if you did not make the change, restore the record or the policy file now. If you did, run `accept`.

## Certificates and CAA

| Headline | What it means | What to do |
|---|---|---|
| **HIGH** · a certificate-challenge record appeared at `_acme-challenge.example.com. TXT` | A record or an alias stands at a challenge name where the file says `none`. Whoever controls that record can get a certificate for the name. | If you did not ask for a certificate for this name, find out who changed your DNS. Also look for the certificate in the certificate logs. |
| **HIGH** · the CAA policy for `example.com.` is weaker than expected | The CAA records that apply to this name permit more than the file: another authority, any account or validation method, wildcards, or no policy at all. A CAA change that permits nothing more gives the plain **MEDIUM** `changed` alert. | If you did not change them, restore them now, then look for certificates that you did not ask for. If you did, run `accept`. |
| **HIGH** · a certificate for a name of `example.com.` comes from an authority that the expectations do not permit | A valid certificate in the public logs comes from an authority that the CAA lines or the `issuer` lines do not permit. | If you did not ask for it, ask its authority to revoke it. Also check your CAA records and your DNS provider account. If you asked for it, allow the authority in those lines by hand. |
| **HIGH** · a wildcard certificate for `example.com.` holds a name that the expectations do not list | A valid wildcard certificate holds a name that no `certname` line lists. | If you did not ask for it, ask its authority to revoke it. If it is yours, run `accept`. |
| **LOW** · certificates name hosts under `example.com.` that the expectations do not list | Valid certificates name hosts that no line lists. One alert holds the list. | Check that each host is yours. Run `accept` to list them, or add a line for each host that the service should watch. |

The last three alerts come only when the config turns on the certificate logs. See [Certificates](config.md#certificates) in config.md.

The block of each of these three alerts starts with a line `cert`. It names the authority and the not-before time of the newest certificate behind the alert, and "and N more" for the others. The newest is the one that the source found last. After the action, a link to crt.sh follows when the source gives the SHA-256 of that certificate. An end message has no link.

The alert about an authority and the alert about a wildcard certificate tell each new certificate with a `changed again` message, a renewal too. A restart tells nothing again. A renewal behind an open alert about hosts sends nothing.

A delegated challenge is a `_acme-challenge` name that is a CNAME, or that holds an NS set. `init` and `snapshot` write its CNAME or NS line. A change of its target gives the **HIGH** record-set alert. The target of a challenge CNAME gives a dangling-name alert only when its zone is no longer delegated. Only a challenge CNAME may point at a name that does not exist inside a live zone. That is the normal state between requests. An NS, MX, or SPF include at a challenge name gives the dangling-name alert as usual when its host is missing.

## The watch itself

| Headline | What it means | What to do |
|---|---|---|
| **MEDIUM** · the records check of `www.example.com. A` has had no usable answer for too long | No server gave a usable answer for too long. An address that this machine has no route to gives no answer. At the default intervals, too long is 5 minutes for the `parent` and `fast` checks, 15 minutes for the `other` and `serial` checks, and 30 minutes for the certificate source. Until a server answers, the service does not see a change there. | Find out why no server answers this machine. For the `delegation` and `ds` checks, the servers are those of the parent zone. For a name outside the domain, such as a mail host, they are the servers of the zone of that name. For a name in a subzone, they are the nameservers of the subzone. For the policy file or the certificate source, the log of the service names the reason. |
| **LOW** · the zone `example.com.` changed, and no check saw a watched record change | The zone serial moved, and no check saw a watched record change at that time. A check that gave no answer then saw nothing. Its own alert comes only at its limit, so this alert can come first. The cause is a change of a record that the file does not watch, or a change that was undone. This alert waits for the next run of each check that has an open alert, and of each zone check that gave no answer. That can take one interval of the check. When the zone moves to another new serial, the service sends the waiting moves at once. The alert does not come for a serial that was reported before. | If you did not change the zone, find out who did. Only a zone transfer shows which record changed. |
| **MEDIUM** · the expectations file of `example.com.` is not valid | The file has a fault. The service goes on with the last valid file. | Fix the file. `validate` names each fault. |

In the first headline, the word after "the" is the kind of check: `delegation`, `ds`, `records`, `serial`, `wildcard`, `policy`, or `certificates`.

### Notices

Notices go to every channel, whatever its `min_severity`. They have no severity and no end. A notice headline starts with 🧪 **TEST**, ⚠️ **DOWN**, or 📝 **CHANGED**.

| Headline | What it means | What to do |
|---|---|---|
| **TEST** · osk-dns-watcher can send to this channel | `test-alert` or `doctor` asked for it. `start.sh` sends one at its end. | Nothing. |
| **DOWN** · osk-dns-watcher did not run for 7 min 34 s | The service found a gap of a minute or more since its last beat. It comes at a start, and at a beat while the service runs, for example after the host slept or the process was paused. No check ran in that time, so the service did not see the changes of that time when they happened. Each gap sends one notice. The block shows `last beat` and `back at`. | If you did not stop osk-dns-watcher or put its host to sleep, find out why. |
| **CHANGED** · the expectations of `example.com.` changed | The file changed. Lines that start with `- ` show what was removed, and lines that start with `+ ` show what was added. Lines that start with `closed ` show the alerts that the removed lines ended. | If you did not make this change, find out who did and restore the file. |

## How an alert ends

Most alerts end when the servers give what the file allows again. They also end when you change the file so that it allows what the servers give, for example with `accept`. The end message starts with ✅ **RESOLVED**. An alert stays open while a server that showed the problem gives no answer, also a server that showed it only after the first message. This is also true when this machine loses its route to the address of that server.

An alert also stays open while a server still gives the old answer. Some DNS providers have many machines behind one nameserver address, and for up to about a minute after a change some of them still give the old answer. The `RESOLVED` message can then wait for the next run of the check. See [Nameservers and answers](limits.md#nameservers-and-answers) in limits.md.

Some alerts end in their own way:

| Alert | Ends when |
|---|---|
| has no expectation and is not checked | the file has the line |
| the expectations file is not valid | the file is valid again |
| has had no usable answer for too long | a server gives a usable answer |
| the zone changed | the serial has been quiet for one `other` interval, 5 minutes at the defaults, after the last message of the alert. Moves that come in between are sent first as one update. A move to a serial that was reported before does not restart the wait. |
| the nameservers give different answers | the split has been gone for 11 checks in a row |
| the three certificate alerts | no valid certificate shows the problem any more. Each certificate that showed it has expired, or the file now allows it. A revoked certificate counts until it expires. |
| the three dangling-name alerts | the name exists again. The end message starts with ⚠️ **CHECK**. |

An alert also ends when you remove the line that its check belongs to. The end then comes inside the `CHANGED` notice of the file, not as a `RESOLVED` or `CHECK` message. The notice lists `closed <severity> <rule> <kind> <name> <type>` for each alert that ended. A webhook gets that notice with those lines, and no `resolve` event. This holds for the dangling-name alerts too.

The NS line and the DS line of the domain are an exception. Their checks stay when you remove the line. The alert of that line then ends with a `RESOLVED` message, and the alert about the missing line opens.

The three dangling-name alerts end with a `CHECK` warning, not a green `RESOLVED`. The name can exist again because you fixed it, or because someone else registered it to take its traffic. The service cannot tell which. The end message asks you to find out who holds the name now. A webhook gets `"event": "resolve"` for both kinds of end.

## How fast a change is seen

At the default intervals, the service sees a change within these times, plus the time that its queries take:

| What changes | Seen within |
|---|---|
| Nameservers, glue, DS, and the domain itself, at the parent zone | 1 min |
| The A, AAAA, MX, and CAA sets of the domain itself, `_acme-challenge` names, and the names listed in `fast` | 1 min |
| Every other line, wildcards, the MTA-STS policy file, and the CAA policy of names below the domain | 5 min |
| Names that your lines point at, outside the domain's own zone | 5 min |
| A change inside the domain's own zone that moves the zone serial | about 15 s |
| Nameservers that give different answers | 10 to 50 min |
| A check with no usable answer | 5 to 15 min, and 30 min for the certificate source |
| Certificates in the public logs | up to 1 h 10 min after the source has them, without a key |

These times were tested in a lab. They were also measured on one real domain at one DNS provider:

- A change of a watched record gave its alert 2 to 20 seconds after the provider took the change.
- An edit of an expectations file took effect in 6 to 10 seconds.
- An alert ended 5 to 18 seconds after the record was put back. In some cases it ended only at the next run of its check, because a machine of the provider still gave the old answer.
- A change that was put back after 5 seconds gave the record alert in 2 of 6 trials and the low zone-changed alert in the other 4.
- The source had each of three certificates 5 to 7 minutes after its issue.
- Without a key, the alert for a certificate with a host that the file does not list came 55 minutes after the issue.

A long run on real domains is not done yet.

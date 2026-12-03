# QGuard upgrade: evidence

Expert testing, not customer research. Measured on 2026-12-03 on the owner's Windows PC and Ubuntu 26.04 (WSL), OpenSSL 3.5.

## Real servers, one machine, two steps

nginx 1.28, Apache 2.4.66, HAProxy 3.2.25 and PostgreSQL 18 were set up the way hardening guides pin them (a classical key-exchange
list; PostgreSQL with its defaults); MariaDB 11.8 and Redis 8 served TLS with defaults; plain HTTP, MQTT and Redis ports ran too.

| Service | `upgrade` (step 1, 11 s) | `upgrade --apply` (step 2, 12 s) | After `SERVER --rollback` |
|---|---|---|---|
| nginx :9443 | classical (x25519), fixable | X25519MLKEM768 | x25519, file byte-identical |
| Apache :9444 | classical, fixable | X25519MLKEM768 | x25519 |
| HAProxy :9445 | classical, fixable | X25519MLKEM768 | x25519 |
| PostgreSQL 18 :5432 (defaults) | classical, fixable | X25519MLKEM768 | x25519 |
| MariaDB 11.8 :3306 | post-quantum already (via MySQL's TLS request) | unchanged | unchanged |
| Redis 8 TLS :6390 | post-quantum already | unchanged | unchanged |
| HTTP :80, MQTT :1883, Redis :6379 | no TLS | unchanged | unchanged |

Defaults measured with OpenSSL 3.5: nginx, Apache, HAProxy, MariaDB and Redis negotiate X25519MLKEM768 out of the box and become
classical when a list is pinned; PostgreSQL 18 is classical out of the box (its own `ssl_groups` default overrides OpenSSL's).

Performance, nginx, one machine: before 3,639 requests/s on a reused connection and 3.34 ms per handshake; after 3,889 requests/s
and 3.65 ms. No extra hop. (QGuard as a proxy measured about half of direct throughput: review/hardening/qguard.md.) A classical-only
client (curl --curves X25519) was still served after the change.

## Defects the real runs found, each fixed with a regression test

1. Files were rebuilt from `nginx -T`, whose stderr messages landed in the last file; `nginx -t` refused it and every file was
   restored. Files are now edited as they are on disk.
2. Backups beside the config were loaded by `include sites-enabled/*`. Backups now live in `~/.acxelin-tls/upgrade-backups`.
3. A graceful reload leaves old workers answering briefly; the live check now waits up to 5 s before deciding.
4. The check's TLS 1.3 client called TLS 1.2-only servers "no TLS" (30 of 208 public sites); it now falls back to TLS 1.2 and
   reports "TLS 1.2 (..., classical)".
5. A completed TLS 1.2 handshake with no group named by OpenSSL was also reported as nothing; it now reports what was negotiated.
6. PostgreSQL 17 and older have no `ssl_groups`; they are now told to upgrade to 18 or use QGuard in front, instead of being edited.

## Public endpoints: the check, one ordinary handshake each (what a browser does on a visit)

208 well-known sites and APIs, India included. Post-quantum: 134. Classical: 67, of which TLS 1.2 only: 18.
No handshake: 7, each explained (anti-bot TLS alert: aliexpress.com, baidu.com, qq.com; no DNS answer from here:
incometax.gov.in, nic.in; bare domains with no server: firebaseio.com, blob.core.windows.net).

Accuracy: a random 40 of them checked again with OpenSSL 3.5's s_client from WSL gave the same verdict for all 40 (the script's
total printed 0 because of Windows line endings in its input; every printed pair matches).

Classical today: airtel.in, amazon.com, amazon.in, api.github.com, api.slack.com, api.stripe.com, bigbasket.com, bing.com, bitbucket.org, bits-pilani.ac.in, bloomberg.com, bsnl.co.in, chase.com, citi.com, digilocker.gov.in, etsy.com, europa.eu, flipkart.com, ghcr.io, github.com, goibibo.com, graph.microsoft.com, gst.gov.in, hcltech.com, hsbc.com, icicibank.com, iitb.ac.in, iitd.ac.in, imdb.com, india.gov.in, infosys.com, irctc.co.in, irs.gov, jio.com, kotak.com, kubernetes.io, live.com, login.microsoftonline.com, makemytrip.com, mastercard.com, mit.edu, mygov.in, netflix.com, netlify.com, office.com, onlinesbi.sbi, outlook.com, quay.io, registry.npmjs.org, reuters.com, sbi.co.in, sebi.gov.in, sectigo.com, slack.com, stanford.edu, stripe.com, swiggy.com, tcs.com, teams.microsoft.com, techmahindra.com, uidai.gov.in, usa.gov, vodafone.com, wikipedia.org, wipro.com, yahoo.com, yandex.ru.

Post-quantum today: accounts.google.com, adobe.com, airbnb.com, akamai.com, americanexpress.com, anthropic.com, api.anthropic.com, api.cloudflare.com, api.dropboxapi.com, api.openai.com, api.paypal.com, api.twilio.com, apple.com, atlassian.com, auth0.com, aws.amazon.com, axisbank.com, azure.microsoft.com, bankofamerica.com, barclays.co.uk, bbc.co.uk, bbc.com, booking.com, bookmyshow.com, box.com, brave.com, cam.ac.uk, canva.com, chatgpt.com, chrome.com, cisa.gov, claude.ai, cloud.google.com, cloudflare-dns.com, cloudflare.com, cnn.com, digicert.com, digitalocean.com, discord.com, dns.google, docker.com, dropbox.com, duckduckgo.com, dynamodb.us-east-1.amazonaws.com, ebay.com, economictimes.indiatimes.com, facebook.com, fastly.com, figma.com, files.pythonhosted.org, firefox.com, gemini.google.com, gitlab.com, gmail.com, go.dev, godaddy.com, google.com, gov.uk, harvard.edu, hdfcbank.com, heroku.com, hindustantimes.com, hub.docker.com, hubspot.com, huggingface.co, icloud.com, ietf.org, indianexpress.com, instagram.com, jiomart.com, letsencrypt.org, linkedin.com, medium.com, meesho.com, microsoft.com, mozilla.org, myntra.com, namecheap.com, nasa.gov, naver.com, ncsc.gov.uk, ndtv.com, nist.gov, notion.so, npci.org.in, npmjs.com, nsa.gov, nykaa.com, nytimes.com, oauth2.googleapis.com, okta.com, ola.com, olx.in, one.one.one.one, openai.com, ox.ac.uk, paytm.com, perplexity.ai, phonepe.com, pinterest.com, pypi.org, python.org, quora.com, razorpay.com, rbi.org.in, reddit.com, s3.amazonaws.com, salesforce.com, shopify.com, spotify.com, stackoverflow.com, storage.googleapis.com, sts.amazonaws.com, substack.com, theguardian.com, thehindu.com, timesofindia.indiatimes.com, tumblr.com, twitch.tv, uber.com, vercel.com, visa.com, w3.org, walmart.com, wellsfargo.com, whatsapp.com, whitehouse.gov, wordpress.com, wsj.com, x.com, youtube.com, zendesk.com, zomato.com, zoom.us.

Raw results: evidence/public-sweep.json.

## The same in the console (Your servers)

Run on the same WSL machine (nginx, Apache, HAProxy, PostgreSQL 18 pinned to classical; MariaDB and a TLS Redis; a plain
Redis and Mosquitto), with `acxelin-qguard console` as root, driven in a browser:

- First screen, before any certificate authority: **Check this computer's servers** lists 10 services with their key
  exchange; the console's own port is not listed.
- **Upgrade all fixable (apache, haproxy, nginx, postgresql)**: one click, 19 s; all four x25519 to X25519MLKEM768, each
  shown with the line it changed. Four **Undo** buttons appear.
- **Undo postgresql**: 18 s; PostgreSQL back to x25519 and fixable again; three Undo buttons left.
- **Check another address**: 127.0.0.1:5432 (PostgreSQL) x25519, 127.0.0.1:3306 (MySQL) X25519MLKEM768, cloudflare.com:443
  and example.com:443 X25519MLKEM768; "bad address" refused with an example of the format.
- **Protect with QGuard** on the plain Redis port: creating the certificate authority leads to the service form with
  127.0.0.1:6379 already filled.
- Settings, Appearance, Dark: the console turns dark with the system set to light.

Found and fixed during this run: a JavaScript syntax error in the new page (no test parsed the pages' scripts;
tools/tests/test_console_scripts.py now does, and fails on that error), the page clipped inside the first-run column, the console listing itself, and no Undo in the page after an upgrade.

## Not covered

- Databases and services of other organisations: only servers run on this machine were changed; public sites were only read.
- Windows servers (IIS/SChannel), Java applications, managed cloud load balancers and OpenSSL older than 3.5: reported, not changed.
- Server versions other than those above (older nginx/Apache builds, PostgreSQL 13 to 17 live, MySQL 8): not run here.

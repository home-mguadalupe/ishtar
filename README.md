# Ishtar

A small self-hosted web UI for the network of an Azure tenant. It takes snapshots of the configuration and answers questions from them. **It only
reads**: the `Reader` role is enough, and there is no code in it that changes Azure. Not affiliated with Microsoft.

Plain Node.js, no dependencies, no build step, no database.

| Page | What it does |
|---|---|
| Overview | Subscriptions, how much there is in each, firewalls, worst findings and last changes |
| Inventory | NICs with the ports they open to the Internet, subnets with their free IPs, VNets, peerings, routes, NSGs and their rules, application security groups, public IPs, private endpoints, NAT gateways, Azure Firewalls with their rules, policies and IP groups, load balancers, application gateways, VPN. Filters, search, sort, CSV. A click on a name shows what it is connected to and the rules that apply |
| Network map | Each VNet with its subnets, their NSG, their way out and the machines inside |
| IP lookup | Where an address is, and the firewall rules, NSG rules and routes for it, through IP groups |
| Traffic check | Follows a connection there and back through NSGs, routes, peerings, DNAT and Azure Firewall, and names the rule or route that allows or blocks it, and the VPN or ExpressRoute connection it takes. One end can be a whole network outside Azure |
| Security | Checks with the reason and the fix for each finding |
| Changes | Every snapshot compared with the one before it |
| Compliance | CIS Azure Foundations (networking) and PCI DSS |

## Try it

```bash
npm run demo   # adds a made-up tenant
npm start      # http://<IP of this computer>:5558, log in with admin / admin and create your account right away
```

## With Docker

```bash
docker compose up -d --build   # https://<server>:8443
```

Set `HTTPS_PORT` and `HTTP_PORT` for other ports. The defaults leave 443 and 80 free.
Until the first account exists, anyone who reaches the port can log in with admin / admin: create yours right away.

## Connect it to Azure

**Sign in with Microsoft** (**Tenants > Sign in with Microsoft**): approve a code in the browser, as with `az login
--use-device-code`. Ishtar then reads Azure as you, so your account needs `Reader` or more on the subscriptions.

- Snapshots go on by themselves while the sign-in is valid: each one renews it, until your company's policy ends it
  or you change your password. Then the page says so, and **Sign in again** goes on with the same history.
- Ishtar only reads, but the stored sign-in (encrypted) can do whatever your account can. Prefer an app registration
  with `Reader` for a server that is always on.
- It uses the public client ID of the Azure CLI, so that is the name in the sign-in logs. **More options** takes another one
  (an app with *Allow public client flows* and the delegated permission *Azure Service Management*).
- Conditional Access often blocks device codes. If so, use one of the two ways below.

**With an app registration** (automatic snapshots). In Cloud Shell:

```bash
az ad sp create-for-rbac --name ishtar-reader --role Reader --scopes /subscriptions/<subscription ID>
```

Add it under **Tenants** with the `tenant`, `appId` and `password` it prints. Use a management group as the scope to
cover many subscriptions. The secret is stored encrypted and never sent to the browser. It expires (after a year by
default); a new one can be set with **Edit**.

**Without one**, with your own login: run the collector where `az login` works, then **Tenants > Import a snapshot**.

```bash
AZURE_TOKEN=$(az account get-access-token --query accessToken -o tsv) node scripts/collect.js snapshot.json.gz
```

The server needs HTTPS access to `login.microsoftonline.com` and `management.azure.com`.

## Configuration

| Variable | Default | |
|---|---|---|
| `PORT`, `BIND` | `5558`, `0.0.0.0` | Without Docker: where it listens. `BIND=127.0.0.1` keeps it to this computer |
| `AUTO_SNAPSHOT_HOURS` | `6` | `0` turns automatic snapshots off |
| `SNAPSHOT_KEEP_DAYS` | `365` | Older snapshots are deleted, except the newest two. One without changes is not stored again |
| `ISHTAR_MASTER_KEY` | *(unset)* | Key for the client secrets (32 bytes, base64). Unset: `data/master.key`, made on first use |
| `TRUST_PROXY` | *(unset)* | `1` only behind a reverse proxy that nothing else can bypass |

Back up `data/` (accounts, connections, key) and `snapshots/`. A snapshot is a map of your network: treat it as confidential.

## What the traffic check does not know

It answers **Not known** instead of guessing when a rule that may match depends on one of these:

- the addresses of service tags such as `Storage`, and of FQDNs, web categories and FQDN tags
- routes learned over BGP (ExpressRoute, VPN) and those of virtual WAN hubs, also when one could win over a wider route of a route table
- the rules of appliances that are not Azure Firewall, and what is behind load balancers and application gateways

The answer counts too. When it has no route, or gets to an Azure Firewall that did not see the TCP connection start, the
connection is **Blocked**. When the connection goes through a firewall and the answer does not, it is **Not known**. NSGs and
firewalls keep state, so their rules are not applied to the answer. When an address is in several VNets, every combination is
checked, and the result is only certain when they agree.

These are not looked at: the NSGs of an appliance on the way, security admin rules of Virtual Network Manager, the firewall
inside a machine, threat intelligence and IDPS. For a definitive answer on one machine, use *IP flow verify* and *Next hop* in
Network Watcher.

## Tests

```bash
npm test
```

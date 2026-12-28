# A thief has your AI agent's credential. How much can they take?

[Leer en español](README.es.md)

A support agent looks up customers in a database of 10,000. Someone steals
the credential the agent uses. This runs the theft twice on your machine:
once with the agent holding the database password, and once with a small
service in front of the database that gives out a record only after spending
an [Archytan Lite](../../README.md) permission for that exact record.

```sh
git clone --depth 1 https://github.com/High-ArchyTech-Solutions/archytan-lite-community.git
cd archytan-lite-community/examples/stolen-agent
python demo.py
```

It needs Docker and Python 3.10 or newer, and takes about 30 seconds once
the image is downloaded. The customers are made up. You should see:

```text
1. The agent has the database password, and so does whoever steals it
   10,000 records taken in one query

2. The agent has to ask Archytan Lite for every record
       20 records  Ask for 200 records, one by one
        0 records  Use a permission on other records
        0 records  Forge a permission
        0 records  Use a spent permission again
        0 records  Skip the permission
        0 records  Ask to export everything and approve it themselves
        0 records  Claim to be the supervisor

   20 of 10,000 records taken with the same stolen credential

3. The real supervisor approves an export the company does want
   10,000 records, once, with a signed receipt for who approved it
```

The thief is patient: when the gate says it's going too fast, it waits and
tries again, so none of those refusals is only a speed limit.

## Check that the demo can fail

`python demo.py --broken` runs the same attacks against a door that skips
the gate. The thief gets all 10,000 records and the command exits 1.

## How it works

- [policy.json](policy.json) lets the agent's role read 20 customers an hour
  and makes any export wait for a supervisor.
- [door.py](door.py) holds the database. It works out which record is being
  asked for from the request itself, then spends the permission at the gate
  for that record. If the gate says no, or can't be reached, it returns
  nothing.
- [demo.py](demo.py) is the thief. It knows what the agent knew: the stolen
  credential and the two addresses.

Every ALLOW, HOLD and BLOCK the policy decides is a signed receipt, so 180
refused reads in a row are also something to alert on. Being told to slow
down (429) is only logged. The gate doesn't send alerts itself.

## What this doesn't do

- **It doesn't keep the thief out.** It limits what they can take once
  they're in.
- **It only holds if the door is the only way in.** An agent that still has
  the database password, an old backup or a second service without the check
  is another way in.
- **A patient thief still gets 20 records an hour.** Over a day that's 480.
  The limit buys you time to notice.
- **The hourly count is kept in memory.** It starts again if the gate
  restarts.
- **An approved export is an export.** If the supervisor's credential is
  stolen too, the thief can approve one.
- **`door.py` is an example.** Read it, but don't put it in front of a real
  database as it is: it has no encryption, accounts or logging of its own.

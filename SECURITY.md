# Security

## Report a problem

Please don't open a public issue for a security problem. Report it privately on GitHub: open the
repository's *Security* tab and choose *Report a vulnerability*. Only the maintainer sees it.

Please write:

- what someone could do with the problem, and what they need for it (for example a program that
  runs as the same Windows user, or someone on the same network);
- the version of LinkFuse, and of the server if you use the tunnel;
- the steps to see it happen.

Leave out your keys, your IP addresses and your `linkfuse.toml`, or replace them.

LinkFuse is kept up by one person in their free time, so there is no promised answer time. You
get an answer in the report, and your name in the changelog if you want that.

## Versions

Only the newest release gets security fixes.

## What counts

These are the parts where a problem matters most:

- the tunnel: its encryption, the pairing, and what the server accepts and forwards;
- anything that lets a program without administrator rights use LinkFuse, which runs as
  administrator, to do what it can't do itself;
- the local proxies: use from another computer, or reaching addresses that should be blocked;
- private data in the log.

The limits that are known and accepted are in the guide, under [Security](docs/guide.md#security).

Every user runs their own server. There is no LinkFuse service, so please test only on your own
server and your own PC.

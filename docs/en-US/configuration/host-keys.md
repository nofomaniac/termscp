# SSH host key verification

When termscp connects to an SFTP or SCP server, it checks the host key presented
by the server before sending any credential (password, keys or SSH agent
identities). The check is done for the destination and for every `ProxyJump`
host configured in your SSH configuration.

## Known hosts files

termscp looks up the host key in:

1. your user known hosts files: the `UserKnownHostsFile` option of your SSH
   configuration, by default `~/.ssh/known_hosts` and `~/.ssh/known_hosts2`;
2. the global known hosts files: the `GlobalKnownHostsFile` option, by default
   `/etc/ssh/ssh_known_hosts` and `/etc/ssh/ssh_known_hosts2` (Unix only);
3. termscp's own `known_hosts` file, in the termscp configuration directory
   (`~/.config/termscp/known_hosts` on Linux and macOS,
   `%USERPROFILE%\.termscp\known_hosts` on Windows).

The OpenSSH files are only read; termscp never modifies them. Keys you trust
from termscp are written to termscp's own file, which is created readable only
by your user.

The OpenSSH file format is supported: hashed host names (`|1|...`), hosts on a
non-standard port (`[host]:2222`), wildcards (`*`, `?`), negated patterns
(`!host`), `@revoked` keys and `@cert-authority` lines for host certificates.

## Unknown hosts

When no key is known for a host, the connection is stopped before
authenticating and termscp shows the key type and its SHA256 fingerprint, for
example:

```txt
The authenticity of host example.com:2222 can't be established.
ssh-ed25519 key fingerprint is SHA256:Q8c0...
```

Compare the fingerprint with the one provided by the server administrator (for
example the output of `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the
server). If you choose **Trust and connect**, the key is added to termscp's
`known_hosts` file and termscp connects again. If you choose **Disconnect**,
the connection is aborted.

If the host is already known with a key of a different type, the popup lists the
known keys: be careful, this may also be a sign of an attack.

## Changed host keys

If the server presents a key different from the one recorded for the host, the
connection is always refused. The error message shows the recorded and the new
SHA256 fingerprints and the file and line of the recorded key. This may mean
that someone is intercepting the connection (man-in-the-middle attack), or that
the server's host key was replaced. If you are sure the change is legitimate,
remove the old line from the indicated file and connect again.

## StrictHostKeyChecking

The `StrictHostKeyChecking` option of your SSH configuration (see
[Configuration](configuration.md), the SSH configuration path) is honoured for
each host:

| Value              | Unknown host                                   | Changed key |
| ------------------ | ---------------------------------------------- | ----------- |
| `ask` (default)    | ask the user                                   | refused     |
| `yes`              | refused                                        | refused     |
| `accept-new`       | accepted and stored in termscp's `known_hosts` | refused     |
| `no` / `off`       | accepted (a warning is written in the log)     | refused     |

## Host certificates

Host certificates signed by a certificate authority listed in a
`@cert-authority` line are accepted if the certificate is a host certificate,
lists the host name among its principals and is within its validity period.
Certificates signed by an unknown authority are checked like plain keys, using
the certified public key.

## SSH agent

When a key is configured for the host (in the [SSH key storage](ssh-keys.md) or
with `IdentityFile` in your SSH configuration), termscp offers only that key from
the SSH agent. All the agent identities are tried only when no key is
configured for the host.

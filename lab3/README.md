# Lab 3 - LAN chat (UDP, no server)

Two interoperable implementations (same JSON datagram format): `java/` and `csharp/`.
Usage for both: `<name> <port> <passphrase>`; all peers of one chat use the same port and passphrase.
Commands: `text`, `/msg name text`, `/users`, `/quit`. Log: `chat-<name>-<port>.log` in the current directory.

## Build and run
Java (8+):
    cd java
    javac --release 8 -d out src/Chat.java
    java -cp out Chat Ana 5000 secret
C# (.NET 8 SDK):
    cd csharp
    dotnet run -- Ana 5000 secret

## Design
- Socket 1 "general": 0.0.0.0:<port>, SO_REUSEADDR -> receives broadcasts (several peers per computer).
- Socket 2 "private": 0.0.0.0:<ephemeral>, sends all datagrams and receives unicast; its endpoint is the
  peer's address (private messages must reach ONE peer, a shared port would deliver to only one socket).
- General channel: directed broadcast of every IPv4 interface (255.255.255.255 if none). Own messages are
  recognised by the peer `id`; duplicates by the message id `mid`.
- Discovery: `join` (broadcast) -> `here` (unicast answers, 1 s window) / `taken` (name in use);
  `ping` every 5 s; `bye` on /quit; 15 s of silence = gone. Simultaneous same-name joins: smaller id wins.
- Private: `pm` unicast, AES-256-GCM, key = PBKDF2-HMAC-SHA256(passphrase, fixed salt, 100000 it.),
  random 12-byte nonce per message, payload = ciphertext||tag, AAD "lanchat-pm". Inner JSON has from/to/text.
- Invalid/oversized (>=4096 B buffer) datagrams, text > 500 chars, bad auth: dropped and logged.

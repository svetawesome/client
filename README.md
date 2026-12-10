# Defensive File Transfer Client (C++)

Client-side component of a secure client-server file transfer system implementing hybrid encryption (RSA + AES) and CRC32 integrity verification.

## Related Repository
- **Server Component:** [DefensiveServer (Python)](https://github.com/svetawesome/DefensiveServer) — required to receive connections, store public keys, and decrypt incoming files.

## Features
- RSA key pair generation (`priv.key`) and automated client registration (`me.info`).
- Hybrid encryption workflow using Crypto++ (RSA-OAEP + AES-CBC) and Base64 encoding.
- TCP socket communication with the server using Boost.Asio.

## Prerequisites & Build
- Windows with Visual Studio (C++17)
- Boost and Crypto++ libraries (managed via `packages.config`)

## How to Run
1. Clone and start the server from [DefensiveServer](https://github.com/svetawesome/DefensiveServer) first.
2. Open `client.sln` in Visual Studio and build the solution.
3. Configure `client/transfer.json` with the server IP, port, username, and target file path.
4. Run the compiled executable.


# BIP-39 Security Research Lab

An advanced security research tool designed to demonstrate and audit vulnerabilities in blockchain wallet generation. This tool specializes in detecting entropy weaknesses in BIP-39 mnemonic generation.

## Features

- **Multi-Chain Support**: Native support for Ethereum/EVM and Bitcoin (SegWit).
- **Dynamic RPC Rotation**: High-resilience networking with automatic failover between multiple RPC nodes.
- **Kernel Log**: Real-time cryptographic event stream for deep auditing.
- **High Performance**: Optimized probe sequence for rapid research.

## GitHub Pages Deployment

Note for GitHub Pages: Browsers do not natively support `.tsx` files. To deploy this successfully on GitHub Pages, you must either:
1. Use a build tool (like Vite or Webpack) to transpile the code to plain JavaScript.
2. Rename `index.tsx` to `index.js` and remove TypeScript type annotations.

## Security Warning

**FOR ACADEMIC AND RESEARCH PURPOSES ONLY.**
Unauthorized access to private wallets is illegal. This tool is intended for security professionals to audit their own systems or research RNG entropy weaknesses.

## License

MIT License - see [LICENSE](LICENSE) for details.

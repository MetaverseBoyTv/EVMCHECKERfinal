
# BIP-39 Hyper-Cluster Lab

An advanced, academic security research tool designed to demonstrate and audit vulnerabilities in blockchain wallet generation. This tool specializes in detecting **deterministic RNG flaws** using a "Hyper-Cluster" permutation engine.

## Features

- **Hyper-Cluster Scan (12x12)**: For every master entropy unit generated, the tool checks 12 unique bit-permutations and 12 derivation paths per permutation (144 total probes per seed).
- **Multi-Chain Support**: Native support for Ethereum/EVM and Bitcoin (SegWit/Legacy).
- **Dynamic RPC Rotation**: High-resilience networking with automatic failover between multiple RPC nodes.
- **AI-Powered Audit**: Integration with Gemini Pro for real-time cryptographic analysis and reporting.
- **Stealth Mode UI**: A high-performance dashboard with a low-latency "Matrix" overlay.

## Getting Started

### Prerequisites

- Node.js environment or a modern web browser that supports ES Modules.
- A valid Google Gemini API Key (configured via `process.env.API_KEY`).

### Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/your-username/hyper-cluster-lab.git
   ```
2. Navigate to the directory and serve the static files:
   ```bash
   npx serve .
   ```

## Deployment on GitHub Pages

This project is configured for static hosting. Simply push the `index.html` and `index.tsx` files to a GitHub repository and enable **GitHub Pages** in the repository settings.

## Security Warning

**FOR ACADEMIC AND RESEARCH PURPOSES ONLY.**
Unauthorized access to private wallets is illegal. This tool is intended for security professionals to audit their own systems or research RNG entropy weaknesses.

## License

MIT License - see [LICENSE](LICENSE) for details.

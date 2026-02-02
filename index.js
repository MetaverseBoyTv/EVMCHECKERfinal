
import React, { useState, useEffect, useRef, useMemo } from 'react';
import { createRoot } from 'react-dom/client';
import { ethers } from "ethers";
import * as bitcoin from 'bitcoinjs-lib';
import { Buffer } from 'buffer';
import ecc from '@bitcoinerlab/secp256k1';

// Polyfill Buffer for browser compatibility (required by bitcoinjs-lib)
if (typeof window !== 'undefined') {
    window.Buffer = Buffer;
}

// Initialize Bitcoin ECC library
bitcoin.initEccLib(ecc);

const h = React.createElement;

const RPC_LIST = [
    "https://eth.llamarpc.com",
    "https://cloudflare-eth.com",
    "https://rpc.flashbots.net",
    "https://1rpc.io/eth",
    "https://eth-mainnet.public.blastapi.io"
];

const MnemonicViewer = ({ mnemonic }) => {
  if (!mnemonic) return h('div', { className: "mnemonic-display" }, "SYSTEM_IDLE: AWAITING_ENTROPY");
  return h('div', { className: "mnemonic-display" },
    mnemonic.split(' ').map((word, i) => h('div', { key: i, className: "word-badge" },
      h('span', { className: "word-index" }, i + 1),
      h('span', { className: "word-text" }, word)
    ))
  );
};

function SecurityLab() {
  const [mnemonic, setMnemonic] = useState("");
  const [address, setAddress] = useState("");
  const [privateKey, setPrivateKey] = useState("");
  const [balance, setBalance] = useState("0.0000");
  const [txCount, setTxCount] = useState(0);
  const [isScanning, setIsScanning] = useState(false);
  const [stats, setStats] = useState({ checks: 0, found: 0, start: Date.now() });
  const [logs, setLogs] = useState([]);
  const [network, setNetwork] = useState('EVM');
  const [rpcStatus, setRpcStatus] = useState("READY");

  const logsEndRef = useRef(null);
  const scanActive = useRef(false); 
  const rpcIndex = useRef(0);
  const providerRef = useRef(new ethers.JsonRpcProvider(RPC_LIST[0]));

  useEffect(() => {
    addLog("Kernel initialized. Cryptographic audit engine standby.", 'success');
  }, []);

  useEffect(() => {
    logsEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [logs]);

  const addLog = (msg, type = 'info') => {
    const time = new Date().toLocaleTimeString('en-GB', { hour12: false });
    setLogs(prev => [...prev, `${type}|[${time}] ${msg}`].slice(-100));
  };

  const switchRpc = () => {
    rpcIndex.current = (rpcIndex.current + 1) % RPC_LIST.length;
    providerRef.current = new ethers.JsonRpcProvider(RPC_LIST[rpcIndex.current]);
    setRpcStatus(`ROTATED: NODE_${rpcIndex.current}`);
    addLog(`Network congestion detected. Switching to node ${rpcIndex.current}...`, 'info');
  };

  const probe = async (phrase) => {
    try {
        const mnemonicObj = ethers.Mnemonic.fromPhrase(phrase);
        const seed = mnemonicObj.computeSeed();
        const root = ethers.HDNodeWallet.fromSeed(seed);

        if (network === 'EVM') {
            const child = root.derivePath(`m/44'/60'/0'/0/0`);
            const provider = providerRef.current;
            
            const timeoutPromise = new Promise((_, reject) => setTimeout(() => reject(new Error('TIMEOUT')), 3500));
            
            const results = await Promise.race([
                Promise.all([
                    provider.getBalance(child.address),
                    provider.getTransactionCount(child.address)
                ]),
                timeoutPromise
            ]);

            const [b, t] = results;

            return {
                addr: child.address,
                pk: child.privateKey,
                bal: ethers.formatEther(b),
                tx: t,
                active: b > 0n || t > 0,
                success: true
            };
        } else {
            const child = root.derivePath(`m/84'/0'/0'/0/0`);
            const pubKey = Buffer.from(child.publicKey.slice(2), 'hex');
            const { address: addr } = bitcoin.payments.p2wpkh({ pubkey: pubKey, network: bitcoin.networks.bitcoin });
            
            const controller = new AbortController();
            const id = setTimeout(() => controller.abort(), 4000);
            
            const res = await fetch(`https://mempool.space/api/address/${addr}`, { signal: controller.signal });
            clearTimeout(id);
            
            if (!res.ok) throw new Error("API_ERROR");
            
            const data = await res.json();
            const balVal = data.chain_stats.funded_txo_sum - data.chain_stats.spent_txo_sum;

            return {
                addr: addr,
                pk: child.privateKey,
                bal: (balVal / 100000000).toFixed(8),
                tx: data.chain_stats.tx_count,
                active: balVal > 0 || data.chain_stats.tx_count > 0,
                success: true
            };
        }
    } catch (e) { 
        if (network === 'EVM') switchRpc();
        return { success: false }; 
    }
  };

  const loop = async () => {
    while (scanActive.current) {
        try {
            const entropy = ethers.randomBytes(16);
            const phrase = ethers.Mnemonic.fromEntropy(entropy).phrase;
            
            const result = await probe(phrase);
            
            if (result && result.success) {
                setRpcStatus("ACTIVE");
                setStats(p => ({ ...p, checks: p.checks + 1 }));
                setMnemonic(phrase);
                setAddress(result.addr);
                setBalance(result.bal);
                setTxCount(result.tx);
                setPrivateKey(result.pk);

                if (result.active) {
                    scanActive.current = false;
                    setIsScanning(false);

                    addLog(`[TARGET ACQUIRED] Wallet with activity found!`, 'success');
                    addLog(`> TYPE: ${network}`, 'success');
                    addLog(`> ADDR: ${result.addr}`, 'success');
                    addLog(`> BAL: ${result.bal}`, 'success');
                    addLog(`> TXS: ${result.tx}`, 'success');
                    addLog(`> WORDS: ${phrase}`, 'success');
                    addLog(`> KEY: ${result.pk}`, 'success');
                    
                    setStats(p => ({ ...p, found: p.found + 1 }));
                    
                    alert(`VULNERABILITY CONFIRMED\n\nWords: ${phrase}\nAddress: ${result.addr}\nBalance: ${result.bal}`);
                    return;
                }
            }
            await new Promise(r => setTimeout(r, 0));
        } catch (e) { 
            addLog("Internal sequence reset.", 'error');
            await new Promise(r => setTimeout(r, 1000));
        }
    }
  };

  const toggle = () => {
    if (isScanning) {
      scanActive.current = false;
      setIsScanning(false);
      addLog("Manual override: Engine terminated.", 'error');
    } else {
      scanActive.current = true;
      setIsScanning(true);
      setStats(p => ({ ...p, start: Date.now(), checks: 0 }));
      addLog(`Firing up ${network} probe sequence...`, 'info');
      loop();
    }
  };

  const pps = useMemo(() => {
    const sec = (Date.now() - stats.start) / 1000;
    return sec > 0 ? (stats.checks / sec).toFixed(1) : "0.0";
  }, [stats.checks, stats.start]);

  const uptime = useMemo(() => {
    const diff = Math.floor((Date.now() - stats.start) / 1000);
    const m = Math.floor(diff / 60);
    const s = diff % 60;
    return `${m}m ${s}s`;
  }, [stats.checks, stats.start]);

  return h('div', { className: "dashboard" },
    h('div', { className: "main-grid" },
      h('div', { className: "col left" },
        h('div', { className: "panel cyber-border header-panel" },
          h('div', { className: "panel-header" },
            h('span', { className: "glow-text" }, "Security Lab v5.2"),
            h('div', { className: "system-indicators" },
              h('span', { className: "indicator-label" }, "NET:"),
              h('span', { className: `status-text ${isScanning ? 'on' : 'off'}` }, rpcStatus),
              h('div', { className: `status-node ${isScanning ? 'active' : ''}` })
            )
          ),
          h('div', { className: "mode-tabs" },
            h('button', { 
              onClick: () => !isScanning && setNetwork('EVM'),
              className: network === 'EVM' ? 'active-btn' : '',
              disabled: isScanning
            }, "ETHEREUM MAINNET"),
            h('button', {
              onClick: () => !isScanning && setNetwork('BTC'),
              className: network === 'BTC' ? 'active-btn' : '',
              disabled: isScanning
            }, "BITCOIN NETWORK")
          ),
          h(MnemonicViewer, { mnemonic: mnemonic }),
          h('div', { className: "action-area" },
            h('button', { onClick: toggle, className: `main-action ${isScanning ? 'danger' : 'success'}` },
              isScanning ? 'HALT AUDIT ENGINE' : 'EXECUTE SEARCH'
            )
          )
        ),
        h('div', { className: "panel stats-panel" },
          h('div', { className: "panel-header" }, "Search Metrics"),
          h('div', { className: "metrics-grid" },
            h('div', { className: "metric" },
              h('span', { className: "label" }, "ADDRESSES_PROBED"),
              h('span', { className: "value" }, stats.checks.toLocaleString())
            ),
            h('div', { className: "metric" },
              h('span', { className: "label" }, "SCAN_VELOCITY"),
              h('span', { className: "value" }, `${pps} /S`)
            ),
            h('div', { className: "metric" },
              h('span', { className: "label" }, "SESSION_UPTIME"),
              h('span', { className: "value" }, uptime)
            ),
            h('div', { className: "metric" },
              h('span', { className: "label" }, "IDENTIFIED_VULNS"),
              h('span', { className: `value ${stats.found > 0 ? 'critical' : 'stable'}` }, stats.found)
            )
          )
        ),
        h('div', { className: "panel data-panel" },
          h('div', { className: "panel-header" }, "Current Target Context"),
          h('div', { className: "data-row" },
            h('span', { className: "label" }, "PUBLIC_ADDR:"),
            h('span', { className: "value monospaced" }, address || 'AWAITING_DATA...')
          ),
          h('div', { className: "data-row" },
            h('span', { className: "label" }, "BALANCE:"),
            h('span', { className: "value monospaced glow-green" }, `${balance} ${network}`)
          ),
          h('div', { className: "data-row" },
            h('span', { className: "label" }, "ACTIVITY:"),
            h('span', { className: "value monospaced" }, `${txCount} txs found`)
          ),
          h('div', { className: "data-row secret" },
            h('span', { className: "label" }, "KEY_FRAG:"),
            h('span', { className: "value monospaced fragment" }, privateKey ? `${privateKey.substring(0, 16)}...` : 'LOCKED')
          )
        )
      ),
      h('div', { className: "col right" },
        h('div', { className: "panel console-panel" },
          h('div', { className: "panel-header" }, "Kernel Event Stream"),
          h('div', { className: "log-console" },
            logs.map((l, i) => {
              const parts = l.split('|');
              const type = parts[0];
              const msg = parts[1];
              return h('div', { key: i, className: `log-line log-${type}` }, msg);
            }),
            h('div', { ref: logsEndRef })
          ),
          h('div', { className: "console-footer" },
            h('span', null, "ALGO: BIP39_PRNG_AUDIT"),
            h('span', null, "MODE: EXHAUSTIVE_SEARCH")
          )
        )
      )
    )
  );
}

const container = document.getElementById('root');
const root = createRoot(container);
root.render(h(SecurityLab));

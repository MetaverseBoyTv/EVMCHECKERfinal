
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

// High-reliability public RPC endpoints for EVM research
const RPC_LIST = [
    "https://eth.llamarpc.com",
    "https://cloudflare-eth.com",
    "https://rpc.flashbots.net",
    "https://1rpc.io/eth",
    "https://eth-mainnet.public.blastapi.io",
    "https://ethereum-rpc.publicnode.com",
    "https://eth.drpc.org"
];

const MnemonicViewer = ({ mnemonic }) => {
  if (!mnemonic) return h('div', { className: "mnemonic-display" }, "KERNEL_IDLE: AWAITING_ENTROPY_INJECTION");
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
  const historyRef = useRef(""); 
  const foundWalletsRef = useRef([]); 
  const providerRef = useRef(new ethers.JsonRpcProvider(RPC_LIST[0]));

  useEffect(() => {
    addLog("Core Kernel v6.0 initialized. Ready for cryptographic audit.", 'success');
  }, []);

  useEffect(() => {
    if (logsEndRef.current) {
        logsEndRef.current.scrollIntoView({ behavior: "smooth" });
    }
  }, [logs]);

  const addLog = (msg, type = 'info') => {
    const time = new Date().toLocaleTimeString('en-GB', { hour12: false });
    setLogs(prev => [...prev, `${type}|[${time}] ${msg}`].slice(-80));
  };

  const rotateRpc = () => {
    rpcIndex.current = (rpcIndex.current + 1) % RPC_LIST.length;
    providerRef.current = new ethers.JsonRpcProvider(RPC_LIST[rpcIndex.current]);
    setRpcStatus(`ROTATE: NODE_${rpcIndex.current}`);
    addLog(`Auto-rotating to peer node ${rpcIndex.current}...`, 'info');
  };

  const downloadLog = () => {
    const blob = new Blob([historyRef.current], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `audit_trace_${new Date().getTime()}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    addLog("Trace log exported.", 'success');
  };

  const downloadJson = () => {
    if (foundWalletsRef.current.length === 0) {
      addLog("Export failed: No valid hits in current session.", 'error');
      return;
    }
    const dataStr = JSON.stringify(foundWalletsRef.current, null, 2);
    const blob = new Blob([dataStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `vulnerable_vectors_${new Date().getTime()}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    addLog(`Exported ${foundWalletsRef.current.length} discovered vectors.`, 'success');
  };

  const probe = async (phrase) => {
    try {
        const mnemonicObj = ethers.Mnemonic.fromPhrase(phrase);
        const seed = mnemonicObj.computeSeed();
        const root = ethers.HDNodeWallet.fromSeed(seed);
        let addr = "";
        let pk = "";

        if (network === 'EVM') {
            const child = root.derivePath(`m/44'/60'/0'/0/0`);
            addr = child.address;
            pk = child.privateKey;
            
            const timeout = new Promise((_, reject) => setTimeout(() => reject(new Error('TIMEOUT')), 4000));
            const results = await Promise.race([
                Promise.all([
                    providerRef.current.getBalance(addr),
                    providerRef.current.getTransactionCount(addr)
                ]),
                timeout
            ]);

            const [b, t] = results;
            const bal = ethers.formatEther(b);
            historyRef.current += `${phrase},${addr},${bal},${t}\n`;

            const hitData = { network: 'EVM', mnemonic: phrase, address: addr, privateKey: pk, balance: bal, txCount: t, path: "m/44'/60'/0'/0/0" };
            if (b > 0n || t > 0) foundWalletsRef.current.push(hitData);

            return { success: true, addr, pk, bal, tx: t, active: b > 0n || t > 0 };
        } else {
            const child = root.derivePath(`m/84'/0'/0'/0/0`);
            pk = child.privateKey;
            const pubKey = Buffer.from(child.publicKey.slice(2), 'hex');
            const { address: btcAddr } = bitcoin.payments.p2wpkh({ pubkey: pubKey, network: bitcoin.networks.bitcoin });
            
            const ctrl = new AbortController();
            const tid = setTimeout(() => ctrl.abort(), 4000);
            const res = await fetch(`https://mempool.space/api/address/${btcAddr}`, { signal: ctrl.signal });
            clearTimeout(tid);
            
            if (!res.ok) throw new Error("API_REJECTED");
            const data = await res.json();
            const balVal = data.chain_stats.funded_txo_sum - data.chain_stats.spent_txo_sum;
            const bal = (balVal / 100000000).toFixed(8);

            historyRef.current += `${phrase},${btcAddr},${bal},${data.chain_stats.tx_count}\n`;

            const hitData = { network: 'BTC', mnemonic: phrase, address: btcAddr, privateKey: pk, balance: bal, txCount: data.chain_stats.tx_count, path: "m/84'/0'/0'/0/0" };
            if (balVal > 0 || data.chain_stats.tx_count > 0) foundWalletsRef.current.push(hitData);

            return { success: true, addr: btcAddr, pk, bal, tx: data.chain_stats.tx_count, active: balVal > 0 || data.chain_stats.tx_count > 0 };
        }
    } catch (e) {
        if (network === 'EVM' && e.message !== 'TIMEOUT') rotateRpc();
        return { success: false };
    }
  };

  const auditLoop = async () => {
    historyRef.current += `phrase,address,balance,tx_count\n`;
    while (scanActive.current) {
        try {
            const entropy = ethers.randomBytes(16);
            const phrase = ethers.Mnemonic.fromEntropy(entropy).phrase;
            const result = await probe(phrase);
            
            if (result && result.success) {
                setStats(p => ({ ...p, checks: p.checks + 1 }));
                setMnemonic(phrase);
                setAddress(result.addr);
                setBalance(result.bal);
                setTxCount(result.tx);
                setPrivateKey(result.pk);
                setRpcStatus("ACTIVE");

                if (result.active) {
                    scanActive.current = false;
                    setIsScanning(false);
                    addLog(`[VULNERABILITY_FOUND] Detected activity at ${result.addr}`, 'success');
                    setStats(p => ({ ...p, found: p.found + 1 }));
                    return;
                }
            }
            // Non-blocking wait
            await new Promise(r => setTimeout(r, 0));
        } catch (e) {
            addLog("Sequence error: Re-synchronizing...", 'error');
            await new Promise(r => setTimeout(r, 1000));
        }
    }
  };

  const toggle = () => {
    if (isScanning) {
      scanActive.current = false;
      setIsScanning(false);
      addLog("Manual override: Engine disengaged.", 'error');
    } else {
      scanActive.current = true;
      setIsScanning(true);
      setStats(p => ({ ...p, start: Date.now(), checks: 0 }));
      addLog(`Initiating entropy sweep on ${network}...`, 'info');
      auditLoop();
    }
  };

  const pps = useMemo(() => {
    const s = (Date.now() - stats.start) / 1000;
    return s > 0 ? (stats.checks / s).toFixed(1) : "0.0";
  }, [stats.checks, stats.start]);

  return h('div', { className: "dashboard" },
    h('div', { className: "main-grid" },
      h('div', { className: "col left" },
        h('div', { className: "panel cyber-border" },
          h('div', { className: "panel-header" },
            h('span', { className: "glow-text" }, "CRYPTO_AUDIT_TERMINAL_v6"),
            h('div', { className: "system-indicators" },
              h('span', { className: "indicator-label" }, "NODE:"),
              h('span', { className: `status-text ${isScanning ? 'on' : 'off'}` }, rpcStatus),
              h('div', { className: `status-node ${isScanning ? 'active' : ''}` })
            )
          ),
          h('div', { className: "mode-tabs" },
            h('button', { onClick: () => !isScanning && setNetwork('EVM'), className: network === 'EVM' ? 'active-btn' : '', disabled: isScanning }, "ETHEREUM_MAINNET"),
            h('button', { onClick: () => !isScanning && setNetwork('BTC'), className: network === 'BTC' ? 'active-btn' : '', disabled: isScanning }, "BITCOIN_SEGWIT")
          ),
          h(MnemonicViewer, { mnemonic }),
          h('div', { className: "action-area", style: { display: 'flex', flexWrap: 'wrap', gap: '8px' } },
            h('button', { onClick: toggle, className: `main-action ${isScanning ? 'danger' : 'success'}`, style: { flex: '1 1 100%' } }, isScanning ? 'STOP_AUDIT' : 'START_AUDIT'),
            h('button', { onClick: downloadLog, className: "main-action btn-secondary", style: { flex: '1' } }, 'CSV_EXPORT'),
            h('button', { onClick: downloadJson, className: "main-action btn-secondary", style: { flex: '1', background: stats.found > 0 ? '#1f6feb' : '#30363d' } }, 'JSON_IMPORT')
          )
        ),
        h('div', { className: "panel stats-panel" },
          h('div', { className: "panel-header" }, "METRICS"),
          h('div', { className: "metrics-grid" },
            h('div', { className: "metric" }, h('span', { className: "label" }, "VECTORS_PROBED"), h('span', { className: "value" }, stats.checks.toLocaleString())),
            h('div', { className: "metric" }, h('span', { className: "label" }, "IPS_VELOCITY"), h('span', { className: "value" }, `${pps} V/S`)),
            h('div', { className: "metric" }, h('span', { className: "label" }, "UPTIME"), h('span', { className: "value" }, `${Math.floor((Date.now() - stats.start)/1000)}s`)),
            h('div', { className: "metric" }, h('span', { className: "label" }, "VULNS_FOUND"), h('span', { className: `value ${stats.found > 0 ? 'critical' : 'stable'}` }, stats.found))
          )
        ),
        h('div', { className: "panel data-panel" },
          h('div', { className: "panel-header" }, "REAL_TIME_ANALYSIS"),
          h('div', { className: "data-row" }, h('span', { className: "label" }, "HASH:"), h('span', { className: "value monospaced" }, address || '---')),
          h('div', { className: "data-row" }, h('span', { className: "label" }, "POOL_BAL:"), h('span', { className: "value monospaced glow-green" }, `${balance} ${network}`)),
          h('div', { className: "data-row" }, h('span', { className: "label" }, "SIG_OPS:"), h('span', { className: "value monospaced" }, `${txCount} verified`)),
          h('div', { className: "data-row secret" }, h('span', { className: "label" }, "PRIVATE:"), h('span', { className: "value monospaced fragment" }, privateKey ? `${privateKey.substring(0, 14)}...[REDACTED]` : 'LOCKED'))
        )
      ),
      h('div', { className: "col right" },
        h('div', { className: "panel console-panel" },
          h('div', { className: "panel-header" }, "KERNEL_LOG"),
          h('div', { className: "log-console" },
            logs.map((l, i) => {
              const [t, m] = l.split('|');
              return h('div', { key: i, className: `log-line log-${t}` }, m);
            }),
            h('div', { ref: logsEndRef })
          ),
          h('div', { className: "console-footer" }, h('span', null, "MODE: EXHAUSTIVE_RECOVERY"), h('span', null, "CORE_HEAT: NOMINAL"))
        )
      )
    )
  );
}

const root = createRoot(document.getElementById('root'));
root.render(h(SecurityLab));

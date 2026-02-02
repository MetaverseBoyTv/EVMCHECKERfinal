
import React, { useState, useEffect, useRef, useMemo } from 'react';
import { createRoot } from 'react-dom/client';
import { ethers } from "ethers";
import * as bitcoin from 'bitcoinjs-lib';
import { Buffer } from 'buffer';
import ecc from '@bitcoinerlab/secp256k1';

// Polyfill Buffer for browser compatibility (required by bitcoinjs-lib)
if (typeof window !== 'undefined') {
    (window as any).Buffer = Buffer;
}

// Initialize Bitcoin ECC library
bitcoin.initEccLib(ecc);

const RPC_LIST = [
    "https://eth.llamarpc.com",
    "https://cloudflare-eth.com",
    "https://rpc.flashbots.net",
    "https://1rpc.io/eth",
    "https://eth-mainnet.public.blastapi.io"
];

const MnemonicViewer = ({ mnemonic }: { mnemonic: string }) => {
  if (!mnemonic) return <div className="mnemonic-display">SYSTEM_IDLE: AWAITING_ENTROPY</div>;
  return (
    <div className="mnemonic-display">
      {mnemonic.split(' ').map((word, i) => (
        <div key={i} className="word-badge">
          <span className="word-index">{i + 1}</span>
          <span className="word-text">{word}</span>
        </div>
      ))}
    </div>
  );
};

function SecurityLab() {
  const [mnemonic, setMnemonic] = useState("");
  const [address, setAddress] = useState("");
  const [privateKey, setPrivateKey] = useState("");
  const [balance, setBalance] = useState("0.0000");
  const [txCount, setTxCount] = useState<number | string>(0);
  const [isScanning, setIsScanning] = useState(false);
  const [stats, setStats] = useState({ checks: 0, found: 0, start: Date.now() });
  const [logs, setLogs] = useState<string[]>([]);
  const [network, setNetwork] = useState<'EVM' | 'BTC'>('EVM');
  const [rpcStatus, setRpcStatus] = useState("READY");

  const logsEndRef = useRef<HTMLDivElement>(null);
  const scanActive = useRef(false); 
  const rpcIndex = useRef(0);
  const providerRef = useRef<ethers.JsonRpcProvider>(new ethers.JsonRpcProvider(RPC_LIST[0]));

  useEffect(() => {
    addLog("Kernel initialized. Cryptographic audit engine standby.", 'success');
  }, []);

  useEffect(() => {
    logsEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [logs]);

  const addLog = (msg: string, type: 'info' | 'success' | 'error' = 'info') => {
    const time = new Date().toLocaleTimeString('en-GB', { hour12: false });
    setLogs(prev => [...prev, `${type}|[${time}] ${msg}`].slice(-100));
  };

  const switchRpc = () => {
    rpcIndex.current = (rpcIndex.current + 1) % RPC_LIST.length;
    providerRef.current = new ethers.JsonRpcProvider(RPC_LIST[rpcIndex.current]);
    setRpcStatus(`ROTATED: NODE_${rpcIndex.current}`);
    addLog(`Network congestion detected. Switching to node ${rpcIndex.current}...`, 'info');
  };

  const probe = async (phrase: string) => {
    try {
        const mnemonicObj = ethers.Mnemonic.fromPhrase(phrase);
        const seed = mnemonicObj.computeSeed();
        const root = ethers.HDNodeWallet.fromSeed(seed);

        if (network === 'EVM') {
            const child = root.derivePath(`m/44'/60'/0'/0/0`);
            
            // Set a timeout for the provider call to prevent hanging
            const provider = providerRef.current;
            const timeoutPromise = new Promise((_, reject) => setTimeout(() => reject(new Error('TIMEOUT')), 3000));
            
            const results: any = await Promise.race([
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
                addr: addr!,
                pk: child.privateKey,
                bal: (balVal / 100000000).toFixed(8),
                tx: data.chain_stats.tx_count,
                active: balVal > 0 || data.chain_stats.tx_count > 0,
                success: true
            };
        }
    } catch (e: any) { 
        if (network === 'EVM') switchRpc();
        return { success: false }; 
    }
  };

  const loop = async () => {
    while (scanActive.current) {
        try {
            const entropy = ethers.randomBytes(16);
            const phrase = ethers.Mnemonic.fromEntropy(entropy).phrase;
            
            const result: any = await probe(phrase);
            
            if (result.success) {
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

                    addLog(`[TARGET ACQUIRED] Wallet with existing activity found!`, 'success');
                    addLog(`> TYPE: ${network}`, 'success');
                    addLog(`> ADDR: ${result.addr}`, 'success');
                    addLog(`> BAL: ${result.bal}`, 'success');
                    addLog(`> TXS: ${result.tx}`, 'success');
                    addLog(`> WORDS: ${phrase}`, 'success');
                    addLog(`> KEY: ${result.pk}`, 'success');
                    
                    setStats(p => ({ ...p, found: p.found + 1 }));
                    
                    alert(`VULNERABILITY CONFIRMED\n\nWords: ${phrase}\nAddress: ${result.addr}\nActivity: ${result.tx} transactions`);
                    return;
                }
            }
            await new Promise(r => setTimeout(r, 0));
        } catch (e: any) { 
            addLog("Search thread hiccup. Resetting sequence...", 'error');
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
  }, [stats.checks]);

  const uptime = useMemo(() => {
    const diff = Math.floor((Date.now() - stats.start) / 1000);
    const m = Math.floor(diff / 60);
    const s = diff % 60;
    return `${m}m ${s}s`;
  }, [stats.checks]);

  return (
    <div className="dashboard">
      <div className="main-grid">
        <div className="col left">
          <div className="panel cyber-border header-panel">
            <div className="panel-header">
              <span className="glow-text">Security Lab v5.1</span>
              <div className="system-indicators">
                <span className="indicator-label">NET:</span>
                <span className={`status-text ${isScanning ? 'on' : 'off'}`}>{rpcStatus}</span>
                <div className={`status-node ${isScanning ? 'active' : ''}`}></div>
              </div>
            </div>
            
            <div className="mode-tabs">
              <button 
                onClick={() => !isScanning && setNetwork('EVM')} 
                className={network === 'EVM' ? 'active-btn' : ''}
                disabled={isScanning}
              >ETHEREUM MAINNET</button>
              <button 
                onClick={() => !isScanning && setNetwork('BTC')} 
                className={network === 'BTC' ? 'active-btn' : ''}
                disabled={isScanning}
              >BITCOIN NETWORK</button>
            </div>

            <MnemonicViewer mnemonic={mnemonic} />

            <div className="action-area">
              <button onClick={toggle} className={`main-action ${isScanning ? 'danger' : 'success'}`}>
                {isScanning ? 'HALT AUDIT ENGINE' : 'EXECUTE SEARCH'}
              </button>
            </div>
          </div>

          <div className="panel stats-panel">
            <div className="panel-header">Search Metrics</div>
            <div className="metrics-grid">
              <div className="metric">
                <span className="label">ADDRESSES_PROBED</span>
                <span className="value">{stats.checks.toLocaleString()}</span>
              </div>
              <div className="metric">
                <span className="label">SCAN_VELOCITY</span>
                <span className="value">{pps} /S</span>
              </div>
              <div className="metric">
                <span className="label">SESSION_UPTIME</span>
                <span className="value">{uptime}</span>
              </div>
              <div className="metric">
                <span className="label">IDENTIFIED_VULNS</span>
                <span className={`value ${stats.found > 0 ? 'critical' : 'stable'}`}>{stats.found}</span>
              </div>
            </div>
          </div>

          <div className="panel data-panel">
             <div className="panel-header">Current Target Context</div>
             <div className="data-row">
               <span className="label">PUBLIC_ADDR:</span>
               <span className="value monospaced">{address || 'AWAITING_DATA...'}</span>
             </div>
             <div className="data-row">
               <span className="label">BALANCE:</span>
               <span className="value monospaced glow-green">{balance} {network}</span>
             </div>
             <div className="data-row">
               <span className="label">ACTIVITY:</span>
               <span className="value monospaced">{txCount} txs found</span>
             </div>
             <div className="data-row secret">
               <span className="label">KEY_FRAG:</span>
               <span className="value monospaced fragment">{privateKey ? `${privateKey.substring(0, 16)}...` : 'LOCKED'}</span>
             </div>
          </div>
        </div>

        <div className="col right">
          <div className="panel console-panel">
            <div className="panel-header">Kernel Event Stream</div>
            <div className="log-console">
              {logs.map((l, i) => {
                const [t, m] = l.split('|');
                return <div key={i} className={`log-line log-${t}`}>{m}</div>;
              })}
              <div ref={logsEndRef} />
            </div>
            <div className="console-footer">
              <span>ALGO: BIP39_PRNG_AUDIT</span>
              <span>MODE: EXHAUSTIVE_SEARCH</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

const root = createRoot(document.getElementById('root')!);
root.render(<SecurityLab />);


import React, { useState, useEffect, useRef, useMemo } from 'react';
import { createRoot } from 'react-dom/client';
import { ethers } from "ethers";
import * as bitcoin from 'bitcoinjs-lib';
import { Buffer } from 'buffer';
import ecc from '@bitcoinerlab/secp256k1';

if (typeof window !== 'undefined') {
    (window as any).Buffer = Buffer;
}

bitcoin.initEccLib(ecc);

const RPC_LIST = [
    "https://eth.llamarpc.com",
    "https://cloudflare-eth.com",
    "https://rpc.flashbots.net",
    "https://1rpc.io/eth",
    "https://eth-mainnet.public.blastapi.io"
];

const MnemonicViewer = ({ mnemonic }: { mnemonic: string }) => {
  if (!mnemonic) return <div className="mnemonic-display">SYSTEM_IDLE: AWAITING_ENTROPY_SEQUENCE</div>;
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
    addLog("System Core initialized. EVM/BTC Search Engine Standby.", 'success');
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
    setRpcStatus(`ROTATED: ${rpcIndex.current}`);
  };

  const probe = async (phrase: string) => {
    try {
        const mnemonicObj = ethers.Mnemonic.fromPhrase(phrase);
        const seed = mnemonicObj.computeSeed();
        const root = ethers.HDNodeWallet.fromSeed(seed);

        if (network === 'EVM') {
            // Standard EVM path
            const child = root.derivePath(`m/44'/60'/0'/0/0`);
            
            // Optimization: Get Balance and Nonce in parallel
            // If the RPC fails, it throws to the catch block to rotate
            const [b, t] = await Promise.all([
                providerRef.current.getBalance(child.address),
                providerRef.current.getTransactionCount(child.address)
            ]);

            return {
                addr: child.address,
                pk: child.privateKey,
                bal: ethers.formatEther(b),
                tx: t,
                active: b > 0n || t > 0, // Even if balance is 0, tx > 0 is interesting for research
                success: true
            };
        } else {
            const child = root.derivePath(`m/84'/0'/0'/0/0`);
            const pubKey = Buffer.from(child.publicKey.slice(2), 'hex');
            const { address: addr } = bitcoin.payments.p2wpkh({ pubkey: pubKey, network: bitcoin.networks.bitcoin });
            
            const res = await fetch(`https://mempool.space/api/address/${addr}`);
            if (!res.ok) throw new Error("API_LIMIT");
            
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
            // High entropy generation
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

                    addLog(`[CRITICAL HIT] Wallet with Activity Detected!`, 'success');
                    addLog(`> NETWORK: ${network}`, 'success');
                    addLog(`> BALANCE: ${result.bal}`, 'success');
                    addLog(`> TX_COUNT: ${result.tx}`, 'success');
                    addLog(`> ADDRESS: ${result.addr}`, 'success');
                    addLog(`> MNEMONIC: ${phrase}`, 'success');
                    addLog(`> PRIVATE KEY: ${result.pk}`, 'success');
                    
                    setStats(p => ({ ...p, found: p.found + 1 }));
                    
                    alert(`VULNERABILITY CONFIRMED!\n\nWords: ${phrase}\nAddress: ${result.addr}\nBalance: ${result.bal}\nActivity: ${result.tx} txs`);
                    return;
                }
            }
            // Yield execution to keep UI responsive
            await new Promise(r => setTimeout(r, 10));
        } catch (e: any) { 
            addLog("Search Thread Interrupted. Recalibrating...", 'error');
            await new Promise(r => setTimeout(r, 2000));
        }
    }
  };

  const toggle = () => {
    if (isScanning) {
      scanActive.current = false;
      setIsScanning(false);
      addLog("System Engine disengaged.", 'error');
    } else {
      scanActive.current = true;
      setIsScanning(true);
      setStats(p => ({ ...p, start: Date.now(), checks: 0 }));
      addLog(`Initializing ${network} search sequence...`, 'info');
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
              <span className="glow-text">Security Lab v5.0</span>
              <div className="system-indicators">
                <span className="indicator-label">RPC:</span>
                <span className={`status-text ${isScanning ? 'on' : 'off'}`}>{rpcStatus}</span>
                <div className={`status-node ${isScanning ? 'active' : ''}`}></div>
              </div>
            </div>
            
            <div className="mode-tabs">
              <button 
                onClick={() => !isScanning && setNetwork('EVM')} 
                className={network === 'EVM' ? 'active-btn' : ''}
                disabled={isScanning}
              >ETHEREUM (EVM)</button>
              <button 
                onClick={() => !isScanning && setNetwork('BTC')} 
                className={network === 'BTC' ? 'active-btn' : ''}
                disabled={isScanning}
              >BITCOIN (P2WPKH)</button>
            </div>

            <MnemonicViewer mnemonic={mnemonic} />

            <div className="action-area">
              <button onClick={toggle} className={`main-action ${isScanning ? 'danger' : 'success'}`}>
                {isScanning ? 'HALT SEARCH ENGINE' : 'START PROBE SEQUENCE'}
              </button>
            </div>
          </div>

          <div className="panel stats-panel">
            <div className="panel-header">Search Performance</div>
            <div className="metrics-grid">
              <div className="metric">
                <span className="label">SEQUENCES_PROBED</span>
                <span className="value">{stats.checks.toLocaleString()}</span>
              </div>
              <div className="metric">
                <span className="label">SCAN_VELOCITY</span>
                <span className="value">{pps} ADDR/S</span>
              </div>
              <div className="metric">
                <span className="label">ELAPSED_TIME</span>
                <span className="value">{uptime}</span>
              </div>
              <div className="metric">
                <span className="label">VULNERABILITIES</span>
                <span className={`value ${stats.found > 0 ? 'critical' : 'stable'}`}>{stats.found}</span>
              </div>
            </div>
          </div>

          <div className="panel data-panel">
             <div className="panel-header">Target Context</div>
             <div className="data-row">
               <span className="label">ADDRESS:</span>
               <span className="value monospaced">{address || 'SCANNING...'}</span>
             </div>
             <div className="data-row">
               <span className="label">BALANCE:</span>
               <span className="value monospaced glow-green">{balance} {network}</span>
             </div>
             <div className="data-row">
               <span className="label">ACTIVITY:</span>
               <span className="value monospaced">{txCount} Transactions</span>
             </div>
             <div className="data-row secret">
               <span className="label">PRIVATE_KEY:</span>
               <span className="value monospaced fragment">{privateKey ? `${privateKey.substring(0, 16)}...` : 'LOCKED'}</span>
             </div>
          </div>
        </div>

        <div className="col right">
          <div className="panel console-panel">
            <div className="panel-header">Kernel Output Stream</div>
            <div className="log-console">
              {logs.map((l, i) => {
                const [t, m] = l.split('|');
                return <div key={i} className={`log-line log-${t}`}>{m}</div>;
              })}
              <div ref={logsEndRef} />
            </div>
            <div className="console-footer">
              <span>ALGORITHM: RANDOM_BIP39_128BIT</span>
              <span>DERIVATION: HARDENED_PATH_0</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

const root = createRoot(document.getElementById('root')!);
root.render(<SecurityLab />);

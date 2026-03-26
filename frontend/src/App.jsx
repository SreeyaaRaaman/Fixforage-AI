import React, { useState, useEffect, useCallback, useRef } from 'react';
import axios from 'axios';
import { FaGithub, FaPlay, FaExclamationTriangle, FaCheckCircle, FaSearch, FaMicrochip } from 'react-icons/fa';
import Editor from '@monaco-editor/react';

// Configure axios for credentials
axios.defaults.withCredentials = true;
const API_BASE = 'http://localhost:3001/api';

function App() {
  const [connected, setConnected] = useState(false);
  
  // LiveFix states
  const [code, setCode] = useState('// Write Javascript or Python code here\\n');
  const [language, setLanguage] = useState('javascript');
  const [liveIssues, setLiveIssues] = useState([]);
  
  // RetroFix states
  const [repoUrl, setRepoUrl] = useState('');
  const [scanning, setScanning] = useState(false);
  const [fixing, setFixing] = useState(false);
  const [scanResults, setScanResults] = useState(null);
  const [activeTab, setActiveTab] = useState('node');
  const [fixSuccess, setFixSuccess] = useState('');

  // debounce ref
  const timerRef = useRef(null);

  useEffect(() => {
    checkConnection();
  }, []);

  const checkConnection = async () => {
    try {
      const res = await axios.get(`${API_BASE}/auth/status`);
      setConnected(res.data.connected);
    } catch (e) {
      console.error(e);
      setConnected(false);
    }
  };

  const loginGithub = () => {
    window.location.href = `${API_BASE}/auth/github`;
  };

  const logoutGithub = async () => {
    await axios.post(`${API_BASE}/auth/logout`);
    setConnected(false);
  };

  // LiveFix Logic
  const handleEditorChange = (value) => {
    setCode(value);
    if (timerRef.current) clearTimeout(timerRef.current);
    timerRef.current = setTimeout(async () => {
      try {
        const res = await axios.post(`${API_BASE}/live-scan`, { code: value, language });
        setLiveIssues(res.data.issues || []);
      } catch (err) {
        console.error('Live scan error:', err);
      }
    }, 1000); // 1s debounce
  };

  const changeLanguage = (lang) => {
    setLanguage(lang);
    setLiveIssues([]);
  };

  // RetroFix Logic
  const handleScan = async () => {
    if (!repoUrl) return;
    setScanning(true);
    setScanResults(null);
    setFixSuccess('');
    try {
      const res = await axios.post(`${API_BASE}/scan`, { repoUrl });
      setScanResults(res.data);
    } catch (e) {
      alert('Failed to scan repo: ' + (e.response?.data?.error || e.message));
    } finally {
      setScanning(false);
    }
  };

  const handleFix = async () => {
    if (!scanResults) return;
    setFixing(true);
    setFixSuccess('');
    try {
      const res = await axios.post(`${API_BASE}/fix`, {
        repoUrl,
        vulnerabilities: scanResults
      });
      if (res.data.success) {
        setFixSuccess(`Security patch generated successfully. PR created at: ${res.data.prUrl || 'your repository'}`);
      }
    } catch (e) {
      alert('Failed to apply fixes: ' + (e.response?.data?.error || e.message));
    } finally {
      setFixing(false);
    }
  };

  const renderIssues = (issues) => {
    if (!issues || issues.length === 0) {
      return (
        <div className="empty-state">
          <FaCheckCircle size={30} color="var(--text-success)" />
          <p>No vulnerabilities found!</p>
        </div>
      );
    }

    return (
      <div className="issue-list">
        {issues.map((item, idx) => (
          <div key={idx} className={`issue-item ${item.severity || 'Moderate'}`}>
            <div className="issue-header">
              <span className="issue-name">{item.name || item.line}</span>
              <span className={`issue-badge ${item.severity === 'Critical' || item.severity === 'High' ? 'badge-danger' : 'badge-warning'}`}>
                {item.severity}
              </span>
            </div>
            {item.version && (
              <div style={{ fontSize: '0.85rem', color: 'rgba(255,255,255,0.6)', marginBottom: '0.5rem' }}>
                Current Version: {item.version} | Fixed Version: {item.fixedVersion}
              </div>
            )}
            {item.description && <div style={{ fontSize: '0.9rem', marginTop: '0.5rem' }}>{item.description}</div>}
            {item.message && <div style={{ fontSize: '0.9rem', marginTop: '0.5rem' }}>{item.message}</div>}
          </div>
        ))}
      </div>
    );
  };

  return (
    <div>
      <header>
        <h1><FaMicrochip size={24} color="var(--text-primary)" /> FixForge AI</h1>
        <div>
          {connected ? (
            <div style={{ display: 'flex', gap: '1rem', alignItems: 'center' }}>
              <span style={{ color: 'var(--text-success)', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <FaCheckCircle size={16} /> Connected
              </span>
              <button className="auth-btn auth-btn-danger" onClick={logoutGithub}>Disconnect</button>
            </div>
          ) : (
            <button className="auth-btn" onClick={loginGithub}>
              <FaGithub size={18} /> Connect GitHub
            </button>
          )}
        </div>
      </header>

      <div className="container">
        {/* Left Side: LiveFix */}
        <section className="panel glass">
          <h2><FaPlay size={18} /> LiveFix Editor</h2>
          <p style={{ fontSize: '0.9rem', color: 'rgba(255,255,255,0.6)' }}>
            Real-time vulnerability detection for your active code.
          </p>
          
          <div className="language-switch">
            <button className={`lang-btn ${language === 'javascript' ? 'active' : ''}`} onClick={() => changeLanguage('javascript')}>
              JavaScript
            </button>
            <button className={`lang-btn ${language === 'python' ? 'active' : ''}`} onClick={() => changeLanguage('python')}>
              Python
            </button>
          </div>

          <div className="editor-wrapper">
            <Editor
              height="100%"
              theme="vs-dark"
              language={language}
              value={code}
              onChange={handleEditorChange}
              options={{ minimap: { enabled: false }, fontSize: 14 }}
            />
          </div>

          <div style={{ marginTop: '1rem' }}>
            <h3 style={{ fontSize: '1rem', marginBottom: '0.5rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <FaExclamationTriangle size={16} color="var(--text-warning)" /> Detected Issues ({liveIssues.length})
            </h3>
            <div style={{ maxHeight: '200px', overflowY: 'auto' }}>
              {renderIssues(liveIssues)}
            </div>
          </div>
        </section>

        {/* Right Side: RetroFix */}
        <section className="panel glass">
          <h2><FaSearch size={18} /> RetroFix Scanner</h2>
          <p style={{ fontSize: '0.9rem', color: 'rgba(255,255,255,0.6)' }}>
            Scan existing GitHub repositories for package vulnerabilities and automatically generate fixes.
          </p>

          <div className="row">
            <input 
              type="text" 
              placeholder="https://github.com/owner/repo"
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
            />
            <button className="btn" onClick={handleScan} disabled={!connected || scanning || !repoUrl}>
              {scanning ? <div className="loader"></div> : 'Scan'}
            </button>
          </div>

          {!connected && (
            <div style={{ fontSize: '0.85rem', color: 'var(--text-warning)' }}>
              * You must connect GitHub to scan repositories.
            </div>
          )}

          {scanResults && (
            <div style={{ marginTop: '1rem', flex: 1, display: 'flex', flexDirection: 'column' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
                <div className="tab-container" style={{ margin: 0 }}>
                  <div className={`tab ${activeTab === 'node' ? 'active' : ''}`} onClick={() => setActiveTab('node')}>
                    Node.js Docs ({scanResults.node.length})
                  </div>
                  <div className={`tab ${activeTab === 'python' ? 'active' : ''}`} onClick={() => setActiveTab('python')}>
                    Python Docs ({scanResults.python.length})
                  </div>
                </div>
                
                <button className="btn" onClick={handleFix} disabled={fixing || (!scanResults.node.length && !scanResults.python.length)}>
                  {fixing ? <div className="loader"></div> : 'Auto Fix'}
                </button>
              </div>

              <div style={{ flex: 1, overflowY: 'auto' }}>
                {activeTab === 'node' ? renderIssues(scanResults.node) : renderIssues(scanResults.python)}
              </div>
            </div>
          )}

          {fixSuccess && (
            <div className="success-state">
              <FaCheckCircle size={20} style={{ display: 'inline', verticalAlign: 'middle', marginRight: '0.5rem' }} />
              {fixSuccess}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

export default App;

import express from 'express';
import cors from 'cors';
import session from 'express-session';
import dotenv from 'dotenv';
import { initDb } from './database.js';
import axios from 'axios';
import { Octokit } from '@octokit/rest';
import * as crypto from 'crypto';
import scanner from './scanner.js';

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3001;

app.use(cors({
  origin: 'http://localhost:5173',
  credentials: true
}));
app.use(express.json());

app.use(session({
  secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
  resave: false,
  saveUninitialized: false,
  cookie: { 
    secure: false, // http in dev
    httpOnly: true,
    maxAge: 24 * 60 * 60 * 1000
  }
}));

// Init DB
initDb().then(() => console.log('SQLite Database Initialized.')).catch(console.error);

// -- AUTHENTICATION --
app.get('/api/auth/github', (req, res) => {
  const redirect_uri = 'http://localhost:3001/api/auth/github/callback';
  const clientId = process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_ID !== 'your_client_id_here' ? process.env.GITHUB_CLIENT_ID : 'Ov23liqNlBNZjIJL2ESf';
  const url = `https://github.com/login/oauth/authorize?client_id=${clientId}&redirect_uri=${redirect_uri}&scope=repo user&prompt=select_account`;
  res.redirect(url);
});

app.get('/api/auth/github/callback', async (req, res) => {
  try {
    const { code } = req.query;
    const clientId = process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_ID !== 'your_client_id_here' ? process.env.GITHUB_CLIENT_ID : 'Ov23liqNlBNZjIJL2ESf';
    const clientSecret = process.env.GITHUB_CLIENT_SECRET && process.env.GITHUB_CLIENT_SECRET !== 'your_client_secret_here' ? process.env.GITHUB_CLIENT_SECRET : '3859840ce7dafe2bf8f4dc6b5c4c37652db78d72';
    
    const response = await axios.post('https://github.com/login/oauth/access_token', {
      client_id: clientId,
      client_secret: clientSecret,
      code
    }, {
      headers: { Accept: 'application/json' }
    });
    
    const accessToken = response.data.access_token;
    if (accessToken) {
      req.session.githubToken = accessToken;
      res.redirect('http://localhost:5173/');
    } else {
      res.status(401).send('OAuth failed');
    }
  } catch (error) {
    console.error('OAuth error:', error.message);
    res.status(500).send('Internal Server Error during OAuth');
  }
});

app.get('/api/auth/status', (req, res) => {
  if (req.session.githubToken) {
    res.json({ connected: true });
  } else {
    res.json({ connected: false });
  }
});

app.post('/api/auth/logout', (req, res) => {
  req.session.destroy();
  res.json({ success: true });
});

// -- SCAN PIPELINE --
app.post('/api/scan', async (req, res) => {
  try {
    if (!req.session.githubToken) return res.status(401).json({ error: 'Unauthorized' });
    const { repoUrl } = req.body;
    if (!repoUrl) return res.status(400).json({ error: 'repoUrl is required' });

    const urlObj = new URL(repoUrl.startsWith('http') ? repoUrl : `https://${repoUrl}`);
    const parts = urlObj.pathname.split('/').filter(Boolean);
    if (parts.length < 2) return res.status(400).json({ error: 'Invalid GitHub URL' });
    const owner = parts[0];
    const repo = parts[1].replace(/\.git$/, '');
    // (removed match code)

    const octokit = new Octokit({ auth: req.session.githubToken });

    const results = { node: [], python: [] };

    // Fetch package.json
    try {
      const packageJsonRes = await octokit.repos.getContent({ owner, repo, path: 'package.json' });
      if (packageJsonRes.data.content) {
        const content = Buffer.from(packageJsonRes.data.content, 'base64').toString('utf8');
        results.node = await scanner.scanNode(content);
      }
    } catch (e) {
      if (e.status !== 404) console.error('Error fetching package.json:', e);
    }

    // Fetch requirements.txt
    try {
      const requirementsRes = await octokit.repos.getContent({ owner, repo, path: 'requirements.txt' });
      if (requirementsRes.data.content) {
        const content = Buffer.from(requirementsRes.data.content, 'base64').toString('utf8');
        results.python = await scanner.scanPython(content);
      }
    } catch (e) {
      if (e.status !== 404) console.error('Error fetching requirements.txt:', e);
    }

    res.json(results);
  } catch (error) {
    console.error('Scan error:', error.message);
    res.status(500).json({ error: 'Scan failed' });
  }
});

// -- AUTO-FIX ENGINE (Creates PR) --
app.post('/api/fix', async (req, res) => {
  try {
    if (!req.session.githubToken) return res.status(401).json({ error: 'Unauthorized' });
    const { repoUrl, vulnerabilities } = req.body;
    
    const urlObj = new URL(repoUrl.startsWith('http') ? repoUrl : `https://${repoUrl}`);
    const parts = urlObj.pathname.split('/').filter(Boolean);
    if (parts.length < 2) return res.status(400).json({ error: 'Invalid GitHub URL' });
    const owner = parts[0];
    const repo = parts[1].replace(/\.git$/, '');

    const octokit = new Octokit({ auth: req.session.githubToken });

    // 1. Get default branch & ref
    const repoData = await octokit.repos.get({ owner, repo });
    const defaultBranch = repoData.data.default_branch;
    const refData = await octokit.git.getRef({ owner, repo, ref: `heads/${defaultBranch}` });
    const baseSha = refData.data.object.sha;

    // 2. Create new branch
    const branchName = `fix/security-patch-${Date.now()}`;
    await octokit.git.createRef({ owner, repo, ref: `refs/heads/${branchName}`, sha: baseSha });

    const treeCreates = [];

    // Let scanner return updated files
    if (vulnerabilities.node && vulnerabilities.node.length > 0) {
      const packageJsonRes = await octokit.repos.getContent({ owner, repo, path: 'package.json' });
      const currentContent = Buffer.from(packageJsonRes.data.content, 'base64').toString('utf8');
      const updatedContent = scanner.applyNodeFix(currentContent, vulnerabilities.node);

      if (updatedContent !== currentContent) {
        const blobRes = await octokit.git.createBlob({ owner, repo, content: updatedContent, encoding: 'utf-8' });
        treeCreates.push({ path: 'package.json', mode: '100644', type: 'blob', sha: blobRes.data.sha });
      }
    }

    if (vulnerabilities.python && vulnerabilities.python.length > 0) {
      const reqRes = await octokit.repos.getContent({ owner, repo, path: 'requirements.txt' });
      const currentContent = Buffer.from(reqRes.data.content, 'base64').toString('utf8');
      const updatedContent = scanner.applyPythonFix(currentContent, vulnerabilities.python);

      if (updatedContent !== currentContent) {
        const blobRes = await octokit.git.createBlob({ owner, repo, content: updatedContent, encoding: 'utf-8' });
        treeCreates.push({ path: 'requirements.txt', mode: '100644', type: 'blob', sha: blobRes.data.sha });
      }
    }

    if (treeCreates.length === 0) return res.json({ success: true, message: 'No changes needed.' });

    // 3. Create tree
    const treeRes = await octokit.git.createTree({ owner, repo, base_tree: baseSha, tree: treeCreates });
    
    // 4. Create commit
    const commitRes = await octokit.git.createCommit({
      owner, repo,
      message: 'Automated Security Fix by FixForge AI\n\nFixes vulnerabilities detected in dependencies.',
      tree: treeRes.data.sha,
      parents: [baseSha]
    });

    // 5. Update Ref
    await octokit.git.updateRef({ owner, repo, ref: `heads/${branchName}`, sha: commitRes.data.sha });

    // 6. Create PR
    const prRes = await octokit.pulls.create({
      owner, repo,
      title: 'Automated Security Fix by FixForge AI',
      head: branchName,
      base: defaultBranch,
      body: 'Fixes vulnerabilities detected in dependencies.'
    });

    res.json({ success: true, prUrl: prRes.data.html_url });
  } catch (error) {
    console.error('Fix error:', error);
    res.status(500).json({ error: 'Auto-fix failed' });
  }
});

// -- LIVEFIX --
app.post('/api/live-scan', async (req, res) => {
  try {
    const { code, language } = req.body;
    let vulnerabilities = [];
    if (language === 'javascript' || language === 'typescript') {
      vulnerabilities = await scanner.scanLiveNode(code);
    } else if (language === 'python') {
      vulnerabilities = await scanner.scanLivePython(code);
    }
    res.json({ issues: vulnerabilities });
  } catch (error) {
    console.error('Live Scan error:', error);
    res.status(500).json({ error: 'Live scan failed' });
  }
});

app.listen(PORT, () => {
  console.log(`Backend resolving on http://localhost:${PORT}`);
});

import { exec } from 'child_process';
import util from 'util';
import fs from 'fs/promises';
import path from 'path';
import os from 'os';
import axios from 'axios';

const execPromise = util.promisify(exec);

async function checkOSV(packages) {
  const issues = [];
  try {
    for (const pkg of packages) {
      const resp = await axios.post('https://api.osv.dev/v1/query', {
        version: pkg.version,
        package: { name: pkg.name, ecosystem: pkg.ecosystem }
      });
      if (resp.data.vulns && resp.data.vulns.length > 0) {
        let fixedVer = null;
        try {
          for (const aff of resp.data.vulns[0].affected || []) {
            if (aff.ranges) {
              for (const rng of aff.ranges) {
                if (rng.events) {
                  const fx = rng.events.find(e => e.fixed);
                  if (fx) fixedVer = fx.fixed;
                }
              }
            }
          }
        } catch (e) {}
        
        issues.push({
          name: pkg.name,
          version: pkg.version,
          severity: 'HIGH (OSV)',
          fixedVersion: fixedVer || 'latest',
          description: resp.data.vulns[0].summary || 'Vulnerability found via OSV'
        });
      }
    }
  } catch (err) {
    console.error('OSV error:', err.message);
  }
  return issues;
}

export async function scanNode(packageJsonStr) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'fixforge-node-'));
  const issues = [];
  try {
    await fs.writeFile(path.join(dir, 'package.json'), packageJsonStr);
    
    try {
      await execPromise('npm install --package-lock-only --ignore-scripts', { cwd: dir });
      try {
        await execPromise('npm audit --json', { cwd: dir });
      } catch (err) {
        if (err.stdout) {
          const auditRes = JSON.parse(err.stdout);
          const vulns = auditRes.vulnerabilities || {};
          for (const [name, vuln] of Object.entries(vulns)) {
            issues.push({
              name,
              version: vuln.nodes && vuln.nodes.length ? vuln.nodes.join(', ') : 'unknown',
              severity: vuln.severity,
              fixedVersion: vuln.fixAvailable ? (typeof vuln.fixAvailable === 'object' ? vuln.fixAvailable.version : 'latest') : 'Manual intervention required'
            });
          }
        }
      }
    } catch (npmErr) {
      console.error('NPM Audit failed, falling back to OSV:', npmErr.message);
    }
    
    // Supplement with OSV
    const pkgObj = JSON.parse(packageJsonStr);
    const deps = { ...pkgObj.dependencies, ...pkgObj.devDependencies };
    const osvPackages = Object.entries(deps).map(([name, version]) => ({
      name,
      version: version.replace(/[\^~]/g, ''),
      ecosystem: 'npm'
    }));
    const osvIssues = await checkOSV(osvPackages);
    for (const oi of osvIssues) {
      if (!issues.find(i => i.name === oi.name)) {
        issues.push(oi);
      }
    }

  } catch (err) {
    console.error('Node scan error:', err);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
  return issues;
}

export async function scanPython(requirementsTxt) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'fixforge-py-'));
  const issues = [];
  try {
    const reqPath = path.join(dir, 'requirements.txt');
    await fs.writeFile(reqPath, requirementsTxt);
    
    try {
      await execPromise(`pip-audit -r ${reqPath} -f json`);
    } catch (err) {
      if (err.stdout) {
        try {
          const auditRes = JSON.parse(err.stdout);
          for (const dep of auditRes) {
            if (dep.vulns && dep.vulns.length > 0) {
              issues.push({
                name: dep.name,
                version: dep.version,
                severity: 'HIGH',
                fixedVersion: dep.vulns[0].fix_versions ? dep.vulns[0].fix_versions[0] : 'latest'
              });
            }
          }
        } catch (parseErr) {}
      } else {
        console.error('Pip-audit failed natively, falling back to OSV:', err.message);
      }
    }

    // parsing requirements.txt for OSV
    const osvPackages = [];
    requirementsTxt.split('\\n').forEach(line => {
      const match = line.trim().match(/^([a-zA-Z0-9_\-]+)==([0-9\.]+)/);
      if (match) {
        osvPackages.push({ name: match[1], version: match[2], ecosystem: 'PyPI' });
      }
    });
    
    const osvIssues = await checkOSV(osvPackages);
    for (const oi of osvIssues) {
      if (!issues.find(i => i.name === oi.name)) {
        issues.push(oi);
      }
    }

  } catch (err) {
    console.error('Python scan error:', err);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
  return issues;
}

export function applyNodeFix(packageJsonStr, vulnerabilities) {
  const pkg = JSON.parse(packageJsonStr);
  let changed = false;

  const patchDep = (deps) => {
    if (!deps) return;
    for (const [name, version] of Object.entries(deps)) {
      const vuln = vulnerabilities.find(v => v.name === name);
      if (vuln && vuln.fixedVersion && vuln.fixedVersion !== 'Manual intervention required') {
        deps[name] = `^${vuln.fixedVersion}`;
        changed = true;
      }
    }
  };

  patchDep(pkg.dependencies);
  patchDep(pkg.devDependencies);

  if (changed) {
    return JSON.stringify(pkg, null, 2) + '\\n';
  }
  return packageJsonStr;
}

export function applyPythonFix(requirementsTxt, vulnerabilities) {
  let lines = requirementsTxt.split('\\n');
  let changed = false;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const match = line.trim().match(/^([a-zA-Z0-9_\-]+)==([0-9\.]+)/);
    if (match) {
      const name = match[1];
      const vuln = vulnerabilities.find(v => v.name.toLowerCase() === name.toLowerCase());
      if (vuln && vuln.fixedVersion) {
        if (vuln.fixedVersion === 'latest') {
          // If we couldn't parse a strict version from the scanner, simply strip the constraint
          // so pip can jump to the latest safe branch natively!
          lines[i] = name;
        } else {
          lines[i] = `${name}==${vuln.fixedVersion}`;
        }
        changed = true;
      }
    }
  }

  if (changed) {
    return lines.join('\\n');
  }
  return requirementsTxt;
}

export async function scanLiveNode(code) {
  // Regex based simple checks
  const issues = [];
  if (code.includes('eval(')) {
    issues.push({ line: 'eval(', message: 'Insecure pattern: avoid eval()', severity: 'Critical' });
  }
  if (code.includes('md5(')) {
    issues.push({ line: 'md5(', message: 'Insecure pattern: md5 is weak', severity: 'High' });
  }
  return issues;
}

export async function scanLivePython(code) {
  const issues = [];
  if (code.includes('eval(')) {
    issues.push({ line: 'eval(', message: 'Insecure pattern: avoid eval()', severity: 'Critical' });
  }
  if (code.includes('pickle.loads(')) {
    issues.push({ line: 'pickle.loads(', message: 'Insecure pattern: avoid pickle for untrusted data', severity: 'High' });
  }
  return issues;
}

export default { checkOSV, scanNode, scanPython, applyNodeFix, applyPythonFix, scanLiveNode, scanLivePython };

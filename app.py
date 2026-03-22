import os
import hashlib
import subprocess
import json
import math
import re
from collections import Counter
from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
import magic
import requests
import yara
import pefile

app = Flask(__name__)
CORS(app)

UPLOAD_FOLDER    = 'uploads'
YARA_RULES_PATH  = 'yara_rules/malware.yar'
MAX_FILE_SIZE    = 50 * 1024 * 1024  # 50MB

app.config['UPLOAD_FOLDER']      = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = MAX_FILE_SIZE

# ── API KEYS ────────────────────────────────────────
VIRUSTOTAL_API_KEY = "YOUR_VIRUSTOTAL_API_KEY_HERE"
# ────────────────────────────────────────────────────

# Load YARA rules once at startup
try:
    yara_rules = yara.compile(YARA_RULES_PATH)
    print("✅ YARA rules loaded")
except Exception as e:
    yara_rules = None
    print(f"⚠️ YARA rules failed to load: {e}")


# ─────────────────────────────────────────
# EXTENSION MISMATCH CHECK
# ─────────────────────────────────────────

SAFE_EXTENSION_MIME = {
    '.txt':  ['text/plain', 'text'],
    '.csv':  ['text/plain', 'text/csv', 'text'],
    '.log':  ['text/plain', 'text'],
    '.md':   ['text/plain', 'text'],
    '.html': ['text/html', 'text'],
    '.htm':  ['text/html', 'text'],
    '.xml':  ['text/xml', 'application/xml', 'text'],
    '.json': ['application/json', 'text'],
    '.js':   ['application/javascript', 'text'],
    '.css':  ['text/css', 'text'],
    '.py':   ['text/x-python', 'text', 'application/x-python'],
    '.sh':   ['text/x-shellscript', 'text'],
    '.jpg':  ['image/jpeg', 'image'],
    '.jpeg': ['image/jpeg', 'image'],
    '.png':  ['image/png', 'image'],
    '.gif':  ['image/gif', 'image'],
    '.bmp':  ['image/bmp', 'image'],
    '.svg':  ['image/svg+xml', 'text'],
    '.webp': ['image/webp', 'image'],
    '.ico':  ['image/x-icon', 'image'],
    '.pdf':  ['application/pdf'],
    '.zip':  ['application/zip', 'application/x-zip'],
    '.tar':  ['application/x-tar'],
    '.gz':   ['application/gzip', 'application/x-gzip'],
    '.rar':  ['application/x-rar', 'application/vnd.rar'],
    '.7z':   ['application/x-7z-compressed'],
    '.mp3':  ['audio/mpeg', 'audio'],
    '.wav':  ['audio/wav', 'audio/x-wav', 'audio'],
    '.mp4':  ['video/mp4', 'video'],
    '.avi':  ['video/x-msvideo', 'video'],
    '.mkv':  ['video/x-matroska', 'video'],
    '.exe':  ['application/x-dosexec', 'application/x-msdownload'],
    '.dll':  ['application/x-dosexec', 'application/x-msdownload'],
    '.docx': ['application/vnd.openxmlformats', 'application/zip'],
    '.xlsx': ['application/vnd.openxmlformats', 'application/zip'],
    '.pptx': ['application/vnd.openxmlformats', 'application/zip'],
    '.doc':  ['application/msword'],
    '.xls':  ['application/vnd.ms-excel'],
    '.ppt':  ['application/vnd.ms-powerpoint'],
}

def check_extension_mismatch(ext, mime):
    if not ext or mime == 'unknown':
        return False
    ext = ext.lower()
    allowed_mimes = SAFE_EXTENSION_MIME.get(ext, None)
    if allowed_mimes is None:
        return False
    for allowed in allowed_mimes:
        if allowed in mime:
            return False
    return True


# ─────────────────────────────────────────
# HELPER FUNCTIONS
# ─────────────────────────────────────────

def calculate_hashes(filepath):
    md5    = hashlib.md5()
    sha1   = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(filepath, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {
        'md5':    md5.hexdigest(),
        'sha1':   sha1.hexdigest(),
        'sha256': sha256.hexdigest()
    }


def calculate_entropy(filepath):
    with open(filepath, 'rb') as f:
        data = f.read()
    if not data:
        return 0.0
    counter = Counter(data)
    total   = len(data)
    entropy = -sum(
        (count / total) * math.log2(count / total)
        for count in counter.values()
    )
    return round(entropy, 4)


def get_file_magic(filepath):
    try:
        mime        = magic.from_file(filepath, mime=True)
        description = magic.from_file(filepath)
        return mime, description
    except Exception as e:
        return "unknown", str(e)


def get_exiftool_metadata(filepath):
    try:
        result = subprocess.run(
            ['exiftool', '-json', filepath],
            capture_output=True, text=True, timeout=30
        )
        data = json.loads(result.stdout)
        return data[0] if data else {}
    except Exception:
        return {}


def run_clamav(filepath):
    try:
        result = subprocess.run(
            ['clamscan', '--no-summary', filepath],
            capture_output=True, text=True, timeout=60
        )
        output = result.stdout + result.stderr
        if 'FOUND' in output:
            match  = re.search(r':\s(.+)\sFOUND', output)
            threat = match.group(1) if match else "Unknown threat"
            return {'status': 'MALICIOUS', 'threat': threat}
        elif 'OK' in output:
            return {'status': 'CLEAN', 'threat': None}
        else:
            return {'status': 'ERROR', 'threat': None}
    except Exception as e:
        return {'status': 'ERROR', 'threat': str(e)}


def run_yara(filepath):
    if not yara_rules:
        return []
    try:
        matches = yara_rules.match(filepath)
        return [
            {
                'rule':        m.rule,
                'severity':    m.meta.get('severity', 'medium'),
                'description': m.meta.get('description', '')
            }
            for m in matches
        ]
    except Exception:
        return []


def analyze_pe(filepath):
    try:
        pe = pefile.PE(filepath)
        suspicious_imports = [
            'VirtualAlloc', 'VirtualProtect', 'WriteProcessMemory',
            'CreateRemoteThread', 'SetWindowsHookEx', 'GetAsyncKeyState',
            'URLDownloadToFile', 'ShellExecute', 'WinExec', 'RegCreateKey'
        ]
        imports          = []
        found_suspicious = []
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        func = imp.name.decode('utf-8', errors='ignore')
                        imports.append(func)
                        if any(s.lower() in func.lower() for s in suspicious_imports):
                            found_suspicious.append(func)
        sections = []
        for section in pe.sections:
            name = section.Name.decode('utf-8', errors='ignore').strip('\x00')
            sections.append({
                'name':         name,
                'virtual_size': section.Misc_VirtualSize,
                'raw_size':     section.SizeOfRawData
            })
        return {
            'is_pe':              True,
            'machine_type':       hex(pe.FILE_HEADER.Machine),
            'compile_time':       pe.FILE_HEADER.TimeDateStamp,
            'sections':           sections,
            'suspicious_imports': found_suspicious,
            'total_imports':      len(imports)
        }
    except Exception:
        return {'is_pe': False}


def extract_strings(filepath, min_length=6):
    try:
        result = subprocess.run(
            ['strings', '-n', str(min_length), filepath],
            capture_output=True, text=True, timeout=30
        )
        all_strings = result.stdout.splitlines()
        suspicious_patterns = [
            r'http[s]?://', r'cmd\.exe', r'powershell',
            r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}',
            r'HKEY_', r'registry', r'password', r'exploit'
        ]
        suspicious = []
        for s in all_strings:
            for pattern in suspicious_patterns:
                if re.search(pattern, s, re.IGNORECASE):
                    suspicious.append(s)
                    break
        return {
            'total_strings':      len(all_strings),
            'suspicious_strings': list(set(suspicious))[:20]
        }
    except Exception:
        return {'total_strings': 0, 'suspicious_strings': []}


def run_binwalk(filepath):
    try:
        result = subprocess.run(
            ['binwalk', filepath],
            capture_output=True, text=True, timeout=30
        )
        lines = [
            l for l in result.stdout.splitlines()
            if l.strip()
            and not l.startswith('DECIMAL')
            and not l.startswith('---')
        ]
        return {
            'embedded_files': len(lines),
            'details':        lines[:10]
        }
    except Exception:
        return {'embedded_files': 0, 'details': []}


# ─────────────────────────────────────────
# THREAT INTEL APIs
# ─────────────────────────────────────────

def check_virustotal(sha256):
    if not VIRUSTOTAL_API_KEY or VIRUSTOTAL_API_KEY == "YOUR_VIRUSTOTAL_API_KEY_HERE":
        return {'status': 'NO_API_KEY', 'data': None}
    try:
        headers = {'x-apikey': VIRUSTOTAL_API_KEY}
        url     = f"https://www.virustotal.com/api/v3/files/{sha256}"
        resp    = requests.get(url, headers=headers, timeout=15)
        if resp.status_code == 200:
            data  = resp.json()
            stats = data['data']['attributes']['last_analysis_stats']
            return {
                'status':     'FOUND',
                'malicious':  stats.get('malicious', 0),
                'suspicious': stats.get('suspicious', 0),
                'clean':      stats.get('undetected', 0),
                'total':      sum(stats.values())
            }
        elif resp.status_code == 404:
            return {'status': 'NOT_FOUND', 'data': None}
        else:
            return {'status': 'ERROR', 'data': None}
    except Exception as e:
        return {'status': 'ERROR', 'data': str(e)}


def check_malwarebazaar(sha256):
    try:
        url    = "https://mb-api.abuse.ch/api/v1/"
        data   = {'query': 'get_info', 'hash': sha256}
        resp   = requests.post(url, data=data, timeout=15)
        result = resp.json()
        if result.get('query_status') == 'hash_found':
            info = result['data'][0]
            return {
                'status':         'FOUND',
                'malware_family': info.get('signature', 'Unknown'),
                'file_type':      info.get('file_type', 'Unknown'),
                'first_seen':     info.get('first_seen', 'Unknown'),
                'tags':           info.get('tags', [])
            }
        else:
            return {'status': 'NOT_FOUND'}
    except Exception as e:
        return {'status': 'ERROR', 'data': str(e)}


# ─────────────────────────────────────────
# VERDICT ENGINE
# ─────────────────────────────────────────

def calculate_verdict(clamav, yara_matches, vt, mb, entropy, pe_analysis):
    score   = 0
    reasons = []

    if clamav['status'] == 'MALICIOUS':
        score += 40
        reasons.append(f"ClamAV: {clamav['threat']}")

    if yara_matches:
        for match in yara_matches:
            if match['severity'] == 'critical':
                score += 30
            elif match['severity'] == 'high':
                score += 20
            else:
                score += 10
            reasons.append(f"YARA: {match['rule']}")

    if vt['status'] == 'FOUND':
        malicious = vt.get('malicious', 0)
        total     = vt.get('total', 1)
        if malicious > 10:
            score += 35
        elif malicious > 3:
            score += 20
        elif malicious > 0:
            score += 10
        if malicious > 0:
            reasons.append(f"VirusTotal: {malicious}/{total} engines flagged")

    if mb['status'] == 'FOUND':
        score += 30
        reasons.append(f"MalwareBazaar: Known malware - {mb.get('malware_family', 'Unknown')}")

    if entropy > 7.5:
        score += 15
        reasons.append(f"High entropy ({entropy}) - possibly packed/encrypted")

    if pe_analysis.get('is_pe') and pe_analysis.get('suspicious_imports'):
        score += 10
        reasons.append(f"Suspicious imports: {', '.join(pe_analysis['suspicious_imports'][:3])}")

    if score >= 60:
        verdict = 'MALICIOUS'
        color   = 'critical'
    elif score >= 30:
        verdict = 'SUSPICIOUS'
        color   = 'warning'
    elif score >= 10:
        verdict = 'POTENTIALLY UNWANTED'
        color   = 'low'
    else:
        verdict = 'CLEAN'
        color   = 'safe'

    return {
        'verdict': verdict,
        'score':   min(score, 100),
        'color':   color,
        'reasons': reasons
    }


# ─────────────────────────────────────────
# ROUTES
# ─────────────────────────────────────────

@app.route('/')
def index():
    return render_template('index.html')


@app.route('/scan', methods=['POST'])
def scan_file():
    if 'file' not in request.files:
        return jsonify({'error': 'No file uploaded'}), 400

    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400

    filepath = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
    file.save(filepath)

    try:
        results = {}

        # Basic info
        file_size                   = os.path.getsize(filepath)
        results['filename']         = file.filename
        results['file_size']        = file_size
        results['file_size_human']  = (
            f"{file_size / 1024:.2f} KB"
            if file_size < 1024 * 1024
            else f"{file_size / (1024*1024):.2f} MB"
        )

        # Hashes
        results['hashes'] = calculate_hashes(filepath)

        # File type
        mime, description           = get_file_magic(filepath)
        results['mime_type']        = mime
        results['file_description'] = description

        # Extension mismatch
        ext                           = os.path.splitext(file.filename)[1].lower()
        results['extension']          = ext
        results['extension_mismatch'] = check_extension_mismatch(ext, mime)

        # Entropy
        results['entropy'] = calculate_entropy(filepath)

        # Metadata
        results['metadata'] = get_exiftool_metadata(filepath)

        # ClamAV
        results['clamav'] = run_clamav(filepath)

        # YARA
        results['yara_matches'] = run_yara(filepath)

        # PE Analysis
        results['pe_analysis'] = analyze_pe(filepath)

        # Strings
        results['strings'] = extract_strings(filepath)

        # Binwalk
        results['binwalk'] = run_binwalk(filepath)

        # Threat Intel APIs
        sha256                   = results['hashes']['sha256']
        results['virustotal']    = check_virustotal(sha256)
        results['malwarebazaar'] = check_malwarebazaar(sha256)

        # Final Verdict
        results['verdict'] = calculate_verdict(
            results['clamav'],
            results['yara_matches'],
            results['virustotal'],
            results['malwarebazaar'],
            results['entropy'],
            results['pe_analysis']
        )

        return jsonify(results)

    except Exception as e:
        return jsonify({'error': str(e)}), 500

    finally:
        if os.path.exists(filepath):
            os.remove(filepath)


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)

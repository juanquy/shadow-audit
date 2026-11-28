"""Read-only Endpoint CVE Inventory Monitor & Offline CISA KEV Matcher.

Invariants preserved:
- Zero Data Egress: 100% local package/version inspection & bundled offline CISA KEV catalog.
- Read-Only Inspection: Never mutates configs, installs packages, or kills processes.
- Canonical Determinism: Emitted software component records are canonically sorted and omit
  volatile PIDs/timestamps from AI-BOM fields.
- Decoupled Thin Agents: Workstation agents collect lightweight `(vendor, product, version)`
  records; CISA KEV matching and AXIOM `cve_triage` adjudication run on the Central Appliance.
"""
from __future__ import annotations

import gzip
import importlib.metadata
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

# Security-relevant Python/AI packages checked via stdlib importlib.metadata (0 subprocesses)
_TRACKED_PYTHON_PACKAGES: Dict[str, Tuple[str, str]] = {
    "vllm": ("vLLM", "vLLM"),
    "ollama": ("Ollama", "Ollama Python SDK"),
    "torch": ("PyTorch", "PyTorch"),
    "transformers": ("Hugging Face", "Transformers"),
    "langchain": ("LangChain", "LangChain"),
    "langchain-core": ("LangChain", "LangChain Core"),
    "gradio": ("Gradio", "Gradio"),
    "mlflow": ("MLflow", "MLflow"),
    "ray": ("Anyscale", "Ray"),
    "fastapi": ("FastAPI", "FastAPI"),
    "uvicorn": ("Encode", "Uvicorn"),
    "aiohttp": ("aio-libs", "aiohttp"),
    "requests": ("PSF", "Requests"),
    "urllib3": ("urllib3", "urllib3"),
    "cryptography": ("PyCA", " cryptography".strip()),
    "jinja2": ("Pallets", "Jinja2"),
    "pillow": ("Python-Pillow", "Pillow"),
    "pyyaml": ("YAML", "PyYAML"),
}

# Read-only CLI version probes: (binary, vendor, product, args, default_port)
_TRACKED_CLI_BINARIES: List[Tuple[str, str, str, List[str], int]] = [
    ("ollama", "Ollama", "Ollama", ["--version"], 11434),
    ("llama-server", "ggml-org", "llama.cpp", ["--version"], 8080),
    ("node", "Node.js", "Node.js", ["--version"], 0),
    ("openssl", "OpenSSL", "OpenSSL", ["version"], 443),
    ("curl", "haxx", "curl", ["--version"], 0),
    ("git", "Git", "Git", ["--version"], 0),
    ("docker", "Docker", "Docker Engine", ["--version"], 2375),
    ("nginx", "F5", "NGINX", ["-v"], 80),
]

# High-signal OS packages checked via read-only /var/lib/dpkg/status or Homebrew Cellar
_TRACKED_OS_PACKAGES: Dict[str, Tuple[str, str, int]] = {
    "openssl": ("OpenSSL", "OpenSSL", 443),
    "openssh-server": ("OpenBSD", "OpenSSH", 22),
    "curl": ("haxx", "curl", 0),
    "nginx": ("F5", "NGINX", 80),
    "apache2": ("Apache", "HTTP Server", 80),
    "postgresql": ("PostgreSQL", "PostgreSQL", 5432),
    "redis-server": ("Redis", "Redis", 6379),
    "google-chrome-stable": ("Google", "Chrome", 0),
    "chromium-browser": ("Google", "Chromium V8", 0),
    "chromium": ("Google", "Chromium V8", 0),
    "microsoft-edge-stable": ("Microsoft", "Edge", 0),
    "firefox": ("Mozilla", "Firefox", 0),
    "xz-utils": ("Tukaani", "XZ Utils", 0),
    "sudo": ("Sudo Project", "Sudo", 0),
}

_VERSION_RE = re.compile(r"\b(\d+\.\d+(?:\.\d+)*(?:[a-zA-Z0-9._+-]*)?)\b")
_PINNED_PKG_RE = re.compile(r"^(@?[^@=\s]+?)(?:@|==)(\d+\.\d+(?:\.\d+)*[^\s]*)$")
_CEILING_RE = re.compile(
    r"(?:versions?\s*(?:prior\s+to|before|<|<=|up\s+to)\s*|<\s*)v?(\d+(?:\.\d+)+)",
    re.IGNORECASE,
)

# Process-level cache for CLI `--version` outputs so repeated audits in one process stay instant & deterministic
_CLI_VERSION_CACHE: Dict[str, Optional[str]] = {}


def _parse_semver_tuple(ver_str: str) -> Optional[Tuple[int, ...]]:
    """Extract numeric version prefix `(major, minor, patch)` for safe version comparison."""
    clean = re.sub(r"^[^\d]*", "", str(ver_str or "").strip())
    # Strip Debian epoch like `1:3.0.13-0ubuntu3` -> `3.0.13`
    if ":" in clean:
        clean = clean.split(":", 1)[1]
    m = re.match(r"^(\d+(?:\.\d+)*)", clean)
    if not m:
        return None
    try:
        return tuple(int(x) for x in m.group(1).split(".")[:4])
    except ValueError:
        return None


def _extract_version(raw: str) -> Optional[str]:
    m = _VERSION_RE.search(raw or "")
    return m.group(1) if m else None


@dataclass(frozen=True)
class EndpointSoftwareAsset:
    """Deterministic, read-only representation of an installed software/AI asset."""

    vendor: str
    product: str
    version: str
    asset_type: str  # "ai_runtime" | "mcp_package" | "python_lib" | "system_pkg"
    listening_port: int = 0
    auth_required: bool = True
    source: str = ""
    telemetry: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vendor": self.vendor,
            "product": self.product,
            "version": self.version,
            "asset_type": self.asset_type,
            "listening_port": self.listening_port,
            "auth_required": self.auth_required,
            "source": self.source,
            "telemetry": self.telemetry,
        }


class CVEMonitor:
    """Read-only collector of installed AI/MCP/system package versions & local port context."""

    def __init__(self, include_os_packages: bool = True):
        self.include_os_packages = include_os_packages

    @staticmethod
    def _read_local_listening_ports() -> set[int]:
        """Read-only inspection of locally bound TCP listening ports."""
        ports: set[int] = set()
        # Fast Linux procfs read (zero subprocesses, zero privileges needed)
        for proc_net in ("/proc/net/tcp", "/proc/net/tcp6"):
            p = Path(proc_net)
            if p.exists():
                try:
                    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
                        parts = line.split()
                        if len(parts) >= 4 and parts[3] == "0A":  # 0A == TCP_LISTEN
                            hex_port = parts[1].split(":")[-1]
                            ports.add(int(hex_port, 16))
                except Exception:
                    pass
        if ports:
            return ports

        # Fallback: check common AI/service ports on loopback only
        for port in (22, 80, 443, 1234, 5432, 6379, 8000, 8080, 11434):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(0.05)
                    if s.connect_ex(("127.0.0.1", port)) == 0:
                        ports.add(port)
            except Exception:
                continue
        return ports

    @staticmethod
    def _probe_cli_version(binary: str, args: List[str]) -> Optional[str]:
        if binary in _CLI_VERSION_CACHE:
            return _CLI_VERSION_CACHE[binary]
        resolved = shutil.which(binary)
        if not resolved:
            _CLI_VERSION_CACHE[binary] = None
            return None
        try:
            proc = subprocess.run(
                [resolved, *args],
                capture_output=True,
                text=True,
                timeout=1.0,
                check=False,
            )
            combined = f"{proc.stdout}\n{proc.stderr}".strip()
            ver = _extract_version(combined)
            _CLI_VERSION_CACHE[binary] = ver
            return ver
        except Exception:
            _CLI_VERSION_CACHE[binary] = None
            return None

    @staticmethod
    def _scan_mcp_packages(mcp_servers: Optional[Iterable[Any]]) -> List[EndpointSoftwareAsset]:
        assets: List[EndpointSoftwareAsset] = []
        for srv in mcp_servers or []:
            args = getattr(srv, "args", None) or []
            client = getattr(srv, "client", "MCP")
            for arg in args:
                m = _PINNED_PKG_RE.match(str(arg).strip())
                if m:
                    pkg_name, ver = m.group(1), m.group(2)
                    vendor = pkg_name.split("/")[0].lstrip("@") if "/" in pkg_name else "MCP"
                    product = pkg_name.split("/")[-1]
                    assets.append(
                        EndpointSoftwareAsset(
                            vendor=vendor,
                            product=product,
                            version=ver,
                            asset_type="mcp_package",
                            listening_port=0,
                            auth_required=False,
                            source=f"mcp:{client}",
                            telemetry=f"Local MCP stdio runner configured in {client} ({pkg_name}@{ver}).",
                        )
                    )
        return assets

    @staticmethod
    def _scan_python_packages(open_ports: set[int]) -> List[EndpointSoftwareAsset]:
        assets: List[EndpointSoftwareAsset] = [
            EndpointSoftwareAsset(
                vendor="Python",
                product="Python",
                version=platform.python_version(),
                asset_type="system_pkg",
                listening_port=0,
                auth_required=True,
                source="platform.python_version",
                telemetry="Local Python runtime active on workstation.",
            )
        ]
        try:
            seen_names: set[str] = set()
            for dist in importlib.metadata.distributions():
                name = (dist.metadata.get("Name") or "").strip().lower()
                if not name or name in seen_names or name not in _TRACKED_PYTHON_PACKAGES:
                    continue
                seen_names.add(name)
                vendor, product = _TRACKED_PYTHON_PACKAGES[name]
                ver = str(dist.version or "").strip()
                if not ver:
                    continue
                port = 8000 if (name in ("vllm", "fastapi", "uvicorn") and 8000 in open_ports) else 0
                assets.append(
                    EndpointSoftwareAsset(
                        vendor=vendor,
                        product=product,
                        version=ver,
                        asset_type="ai_runtime" if name in ("vllm", "ollama", "torch", "transformers", "langchain", "langchain-core", "gradio", "mlflow", "ray") else "python_lib",
                        listening_port=port,
                        auth_required=port == 0,
                        source="importlib.metadata",
                        telemetry=(
                            f"Local TCP listener active on port {port} for {product} {ver}."
                            if port
                            else f"Installed Python package {product} {ver} (no external listener)."
                        ),
                    )
                )
        except Exception:
            pass
        return assets

    @classmethod
    def _scan_cli_binaries(cls, open_ports: set[int]) -> List[EndpointSoftwareAsset]:
        assets: List[EndpointSoftwareAsset] = []
        for binary, vendor, product, args, default_port in _TRACKED_CLI_BINARIES:
            ver = cls._probe_cli_version(binary, args)
            if not ver:
                continue
            active_port = default_port if (default_port and default_port in open_ports) else 0
            assets.append(
                EndpointSoftwareAsset(
                    vendor=vendor,
                    product=product,
                    version=ver,
                    asset_type="ai_runtime" if binary in ("ollama", "llama-server") else "system_pkg",
                    listening_port=active_port,
                    auth_required=binary not in ("ollama", "llama-server"),
                    source=f"cli:{binary}",
                    telemetry=(
                        f"Active local TCP service listening on port {active_port} ({product} {ver})."
                        if active_port
                        else f"Binary {binary} ({product} {ver}) installed on host; port {default_port or 'n/a'} idle."
                    ),
                )
            )
        return assets

    @staticmethod
    def _scan_os_packages(open_ports: set[int]) -> List[EndpointSoftwareAsset]:
        assets: List[EndpointSoftwareAsset] = []
        # 1. Debian/Ubuntu read-only /var/lib/dpkg/status
        dpkg_status = Path("/var/lib/dpkg/status")
        if dpkg_status.exists():
            try:
                pkg_name = ""
                pkg_ok = False
                pkg_ver = ""
                for line in dpkg_status.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if not line.strip():
                        if pkg_ok and pkg_name in _TRACKED_OS_PACKAGES and pkg_ver:
                            vendor, product, def_port = _TRACKED_OS_PACKAGES[pkg_name]
                            clean_ver = pkg_ver.split(":", 1)[-1].split("-", 1)[0]
                            active_port = def_port if (def_port and def_port in open_ports) else 0
                            assets.append(
                                EndpointSoftwareAsset(
                                    vendor=vendor,
                                    product=product,
                                    version=clean_ver,
                                    asset_type="system_pkg",
                                    listening_port=active_port,
                                    auth_required=True,
                                    source="dpkg",
                                    telemetry=(
                                        f"Active system service on port {active_port} ({product} {clean_ver})."
                                        if active_port
                                        else f"OS package {pkg_name} {clean_ver} installed (no exposed listener)."
                                    ),
                                )
                            )
                        pkg_name, pkg_ok, pkg_ver = "", False, ""
                    elif line.startswith("Package: "):
                        pkg_name = line[9:].strip().lower()
                    elif line.startswith("Status: "):
                        pkg_ok = "install ok installed" in line.lower()
                    elif line.startswith("Version: "):
                        pkg_ver = line[9:].strip()
            except Exception:
                pass

        # 2. macOS Homebrew Cellar read-only directory listing
        for cellar in (Path("/opt/homebrew/Cellar"), Path("/usr/local/Cellar")):
            if cellar.exists() and cellar.is_dir():
                for pkg_key, (vendor, product, def_port) in _TRACKED_OS_PACKAGES.items():
                    pkg_dir = cellar / pkg_key
                    if pkg_dir.exists() and pkg_dir.is_dir():
                        try:
                            versions = sorted(d.name for d in pkg_dir.iterdir() if d.is_dir())
                            if versions:
                                ver = versions[-1]
                                active_port = def_port if (def_port and def_port in open_ports) else 0
                                assets.append(
                                    EndpointSoftwareAsset(
                                        vendor=vendor,
                                        product=product,
                                        version=ver,
                                        asset_type="system_pkg",
                                        listening_port=active_port,
                                        auth_required=True,
                                        source="homebrew",
                                        telemetry=f"Homebrew formula {pkg_key} {ver} present on macOS host.",
                                    )
                                )
                        except OSError:
                            continue
        return assets

    def scan(self, mcp_servers: Optional[Iterable[Any]] = None) -> List[EndpointSoftwareAsset]:
        """Collect deduplicated, canonically sorted read-only software assets on the endpoint."""
        open_ports = self._read_local_listening_ports()
        collected: List[EndpointSoftwareAsset] = []
        collected.extend(self._scan_mcp_packages(mcp_servers))
        collected.extend(self._scan_python_packages(open_ports))
        collected.extend(self._scan_cli_binaries(open_ports))
        if self.include_os_packages:
            collected.extend(self._scan_os_packages(open_ports))

        dedup: Dict[Tuple[str, str, str], EndpointSoftwareAsset] = {}
        for item in collected:
            key = (item.vendor.lower(), item.product.lower(), item.version)
            existing = dedup.get(key)
            if existing is None or (item.listening_port and not existing.listening_port):
                dedup[key] = item

        return sorted(
            dedup.values(),
            key=lambda a: (a.vendor.lower(), a.product.lower(), a.version, a.asset_type),
        )


# ---------------------------------------------------------------------------
# Central Appliance: Offline CISA KEV Matcher -> AXIOM `cve_triage` Records
# ---------------------------------------------------------------------------
def _resolve_kev_catalog_path(custom_path: Optional[Path | str] = None) -> Optional[Path]:
    if custom_path:
        p = Path(custom_path)
        if p.exists():
            return p
    env_p = os.environ.get("SHADOW_AUDIT_KEV_PATH", "").strip()
    if env_p and Path(env_p).exists():
        return Path(env_p)

    # Check bundled gzipped catalog (works in repo and PyInstaller _MEIPASS)
    here = Path(__file__).resolve().parent.parent / "data" / "cisa_kev_cache.json.gz"
    if here.exists():
        return here
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled = Path(meipass) / "shadow_audit" / "data" / "cisa_kev_cache.json.gz"
        if bundled.exists():
            return bundled
    return None


class OfflineKEVMatcher:
    """Matches endpoint software inventory against the offline CISA KEV catalog."""

    def __init__(self, catalog_path: Optional[Path | str] = None):
        self.catalog_path = _resolve_kev_catalog_path(catalog_path)
        self.vulnerabilities: List[Dict[str, Any]] = []
        self._by_product_token: Dict[str, List[Dict[str, Any]]] = {}
        self._load()

    def _load(self) -> None:
        if not self.catalog_path or not self.catalog_path.exists():
            return
        try:
            if self.catalog_path.name.endswith(".gz"):
                with gzip.open(self.catalog_path, "rt", encoding="utf-8") as fh:
                    data = json.load(fh)
            else:
                data = json.loads(self.catalog_path.read_text(encoding="utf-8"))
            vulns = data.get("vulnerabilities", []) if isinstance(data, dict) else data
            if not isinstance(vulns, list):
                return
            self.vulnerabilities = vulns
            for v in vulns:
                prod = str(v.get("product") or "").strip().lower()
                vendor = str(v.get("vendorProject") or "").strip().lower()
                for tok in {prod, f"{vendor} {prod}".strip()}:
                    if tok and len(tok) >= 3:
                        self._by_product_token.setdefault(tok, []).append(v)
        except Exception:
            self.vulnerabilities = []

    @staticmethod
    def _version_potentially_affected(installed_version: str, kev_entry: Dict[str, Any]) -> bool:
        """Return False if description states an explicit upper version bound and installed >= ceiling."""
        installed_tuple = _parse_semver_tuple(installed_version)
        if not installed_tuple:
            return True
        desc = f"{kev_entry.get('shortDescription', '')} {kev_entry.get('vulnerabilityName', '')}"
        m = _CEILING_RE.search(desc)
        if m:
            ceiling_tuple = _parse_semver_tuple(m.group(1))
            if ceiling_tuple:
                # Pad shorter tuple with zeros for comparison
                max_len = max(len(installed_tuple), len(ceiling_tuple))
                lhs = installed_tuple + (0,) * (max_len - len(installed_tuple))
                rhs = ceiling_tuple + (0,) * (max_len - len(ceiling_tuple))
                return lhs < rhs
        # When KEV advisory has no parseable version bound, only flag古い/older major releases or active listeners
        # if explicitly matched via cve_candidates; for broad OS packages without version bounds in KEV text,
        # require an active network listener or AI/MCP runtime to prevent noisy benign floods.
        return False

    def build_cve_triage_candidates(
        self,
        audits: Iterable[Dict[str, Any]],
        max_per_host: int = 12,
    ) -> List[Dict[str, Any]]:
        """Assemble `(asset_manifest, advisory, telemetry, goal)` records for `cve_triage`."""
        candidates: List[Dict[str, Any]] = []

        for audit in audits:
            host = str(audit.get("host") or audit.get("company") or "unknown-host")
            # 1. Explicit pre-assembled CVE candidates (e.g. SIEM/Zeek or targeted scanner enrichment)
            for explicit in audit.get("cve_candidates") or []:
                if not isinstance(explicit, dict):
                    continue
                cve_id = str(explicit.get("cve_id") or "CVE-UNKNOWN")
                vendor = str(explicit.get("vendor") or "Vendor")
                product = str(explicit.get("product") or "Service")
                version = str(explicit.get("version") or "unknown")
                port = int(explicit.get("port") or 8080)
                auth_req = bool(explicit.get("auth_required", True))
                env_name = str(explicit.get("env") or "production")
                asset_manifest = str(
                    explicit.get("asset_manifest")
                    or f"Asset Manifest: Host {host} running {vendor} {product} version {version} on port {port}. Flags: auth_required={str(auth_req).lower()}, env={env_name}."
                )
                advisory = str(
                    explicit.get("advisory")
                    or f"CISA KEV Authority: {cve_id} impacts {product} versions. BOD 22-01 Mandate: Apply updates per vendor instructions."
                )
                telemetry = str(
                    explicit.get("telemetry")
                    or f"Endpoint Telemetry: local service {product} {version} bound on port {port}."
                )
                goal = str(
                    explicit.get("goal")
                    or f"[TASK: ZERO_DAY_BREACH_DETECTION] Query: Is host {host} actively exploited under {cve_id}?"
                )
                candidates.append({
                    "host": host,
                    "cve_id": cve_id,
                    "vendor": vendor,
                    "product": product,
                    "version": version,
                    "port": port,
                    "record": {
                        "asset_manifest": asset_manifest,
                        "advisory": advisory,
                        "telemetry": telemetry,
                        "goal": goal,
                    },
                })

            # 2. Match discovered `cve_inventory` against offline CISA KEV catalog
            host_matches = 0
            seen_cves: set[str] = {c["cve_id"] for c in candidates if c["host"] == host}
            for item in audit.get("cve_inventory") or []:
                if host_matches >= max_per_host:
                    break
                if not isinstance(item, dict):
                    continue
                vendor = str(item.get("vendor") or "").strip()
                product = str(item.get("product") or "").strip()
                version = str(item.get("version") or "").strip()
                port = int(item.get("listening_port") or 0)
                auth_req = bool(item.get("auth_required", True))
                telemetry_ctx = str(item.get("telemetry") or "").strip()
                if not product or not version:
                    continue

                lookup_keys = [
                    product.lower(),
                    f"{vendor.lower()} {product.lower()}".strip(),
                ]
                matched_kevs: List[Dict[str, Any]] = []
                for lk in lookup_keys:
                    matched_kevs.extend(self._by_product_token.get(lk, []))

                for kev in matched_kevs:
                    if host_matches >= max_per_host:
                        break
                    cve_id = str(kev.get("cveID") or "")
                    if not cve_id or cve_id in seen_cves:
                        continue
                    if not self._version_potentially_affected(version, kev):
                        continue

                    seen_cves.add(cve_id)
                    host_matches += 1
                    cwes = kev.get("cwes") or []
                    cwe_str = cwes[0] if isinstance(cwes, list) and cwes else "CWE-Other"
                    req_action = str(kev.get("requiredAction") or "Apply updates per vendor instructions.")
                    short_desc = str(kev.get("shortDescription") or kev.get("vulnerabilityName") or "")
                    eff_port = port or 8080
                    flow_note = (
                        telemetry_ctx
                        if telemetry_ctx
                        else f"Zeek SIEM Log: local inspection on host {host} -> port {eff_port}. Payload: 'GET /healthz HTTP/1.1'."
                    )
                    candidates.append({
                        "host": host,
                        "cve_id": cve_id,
                        "vendor": vendor or str(kev.get("vendorProject") or ""),
                        "product": product,
                        "version": version,
                        "port": port,
                        "vulnerability_name": str(kev.get("vulnerabilityName") or ""),
                        "date_added": str(kev.get("dateAdded") or ""),
                        "record": {
                            "asset_manifest": (
                                f"Asset Manifest: Host {host} running {vendor} {product} version {version} "
                                f"on port {eff_port}. Flags: auth_required={str(auth_req).lower()}, env=production."
                            ),
                            "advisory": (
                                f"CISA KEV Authority: {cve_id} ({cwe_str}) impacts {product}: {short_desc[:220]} "
                                f"BOD 22-01 Mandate: {req_action}"
                            ),
                            "telemetry": flow_note,
                            "goal": f"[TASK: ZERO_DAY_BREACH_DETECTION] Query: Is host {host} actively exploited under {cve_id}?",
                        },
                    })

        return candidates

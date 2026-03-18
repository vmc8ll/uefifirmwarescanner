#!/usr/bin/env python3
"""
UEFI Firmware Security Scanner
Author: Ilya Markin
Purpose: Analyze UEFI firmware images for security vulnerabilities, 
         extract components, and detect known threats.
Based on: CHIPSEC, FwHunt, and uefi_firmware parser methodologies
"""

import os
import sys
import json
import hashlib
import argparse
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any
import logging
from datetime import datetime
import struct

# Try importing optional dependencies
try:
    import uefi_firmware
    UEFI_FW_AVAILABLE = True
except ImportError:
    UEFI_FW_AVAILABLE = False
    print("[!] uefi_firmware module not installed. Run: pip install uefi_firmware")

try:
    import yaml
    YAML_AVAILABLE = True
except ImportError:
    YAML_AVAILABLE = False
    print("[!] PyYAML not installed. Run: pip install pyyaml (optional for FwHunt rules)")

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('UEFIScanner')

class UEFIFirmwareScanner:
    """
    Main scanner class for UEFI firmware analysis
    Combines static analysis, known threat detection, and component extraction
    """
    
    # Known threat signatures based on CHIPSEC blocklist [citation:2]
    KNOWN_THREATS = {
        'LoJax': {
            'guids': ['{7c79ac8c-5e6c-4e3d-ba6f-c260ee7c172e}'],
            'names': ['SystemSmmRuntimeRt'],
            'description': 'First UEFI rootkit found in the wild (Sednit/APT28)',
            'reference': 'ESET'
        },
        'ThinkPwn': {
            'guids': ['{7c79ac8c-5e6c-4e3d-ba6f-c260ee7c172e}'],
            'names': ['SystemSmmRuntimeRt'],
            'description': 'SystemSmmRuntimeRt SMM code execution vulnerability',
            'reference': 'cr4.sh'
        },
        'HT_UEFI_Rootkit': {
            'hashes': [],  # Would be populated from config
            'description': 'HackingTeam commercial UEFI rootkit',
            'reference': 'McAfee ATR'
        },
        'MR_UEFI_Rootkit': {
            'description': 'MosaicRegressor APT UEFI implant',
            'reference': 'Kaspersky'
        },
        'FirmwareBleed': {
            'description': 'SMM Return Stack Buffer stuffing vulnerability',
            'reference': 'Binarly'
        }
    }

    # Critical NVRAM variables to check
    CRITICAL_NVRAM_VARS = [
        'SecureBoot', 'SetupMode', 'CustomMode', 'PK', 'KEK', 'db', 'dbx'
    ]

    def __init__(self, firmware_path: str, output_dir: str = None, verbose: bool = False):
        """
        Initialize the scanner
        
        Args:
            firmware_path: Path to firmware image (.bin, .rom, .fd, .cap)
            output_dir: Directory for extracted components and reports
            verbose: Enable verbose output
        """
        self.firmware_path = Path(firmware_path)
        if not self.firmware_path.exists():
            raise FileNotFoundError(f"Firmware not found: {firmware_path}")
        
        self.verbose = verbose
        if verbose:
            logger.setLevel(logging.DEBUG)
        
        # Setup output directory
        if output_dir:
            self.output_dir = Path(output_dir)
        else:
            self.output_dir = Path(f"{firmware_path}_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}")
        
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        # Initialize results storage
        self.results = {
            'firmware': {
                'path': str(self.firmware_path),
                'size': self.firmware_path.stat().st_size,
                'md5': self._calculate_hash('md5'),
                'sha1': self._calculate_hash('sha1'),
                'sha256': self._calculate_hash('sha256')
            },
            'analysis_timestamp': datetime.now().isoformat(),
            'structure': {},
            'components': [],
            'threats': [],
            'nvram_vars': [],
            'secure_boot_status': {},
            'warnings': []
        }
        
        # Setup for component extraction
        self.components_dir = self.output_dir / 'components'
        self.components_dir.mkdir(exist_ok=True)
        
        logger.info(f"Initialized scanner for: {firmware_path}")
        logger.info(f"Output directory: {self.output_dir}")

    def _calculate_hash(self, algorithm: str) -> str:
        """Calculate hash of firmware file"""
        hash_func = hashlib.new(algorithm)
        with open(self.firmware_path, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b''):
                hash_func.update(chunk)
        return hash_func.hexdigest()

    def detect_firmware_type(self) -> str:
        """
        Detect firmware type using uefi_firmware AutoParser [citation:7]
        
        Returns:
            Firmware type string
        """
        if not UEFI_FW_AVAILABLE:
            logger.warning("uefi_firmware not available, using basic detection")
            return self._basic_firmware_detection()
        
        try:
            with open(self.firmware_path, 'rb') as f:
                data = f.read()
            
            parser = uefi_firmware.AutoParser(data)
            fw_type = parser.type()
            
            if fw_type != 'unknown':
                logger.info(f"Detected firmware type: {fw_type}")
                return fw_type
            else:
                logger.warning("Firmware type unknown, trying brute force...")
                return self._brute_force_detection(data)
        except Exception as e:
            logger.error(f"Error detecting firmware type: {e}")
            return 'unknown'

    def _basic_firmware_detection(self) -> str:
        """Basic firmware detection based on signatures"""
        with open(self.firmware_path, 'rb') as f:
            data = f.read(1024)
        
        # Check for UEFI signatures
        if b'_FVH' in data or b'FVH' in data:
            return 'UEFI Firmware Volume'
        elif b'DELL' in data and b'PFS' in data:
            return 'Dell PFS'
        elif b'$CPD' in data:
            return 'Intel ME'
        else:
            return 'unknown'

    def _brute_force_detection(self, data: bytes) -> str:
        """
        Brute force detection - search for firmware volume headers [citation:7]
        """
        # Look for FVH signature (_FVH)
        if b'_FVH' in data:
            return 'UEFI Firmware Volume (brute force)'
        return 'unknown'

    def parse_firmware_structure(self) -> Dict:
        """
        Parse firmware structure using uefi_firmware parser [citation:7]
        
        Returns:
            Dictionary with parsed structure
        """
        if not UEFI_FW_AVAILABLE:
            logger.error("uefi_firmware required for structure parsing")
            return {}
        
        structure = {}
        try:
            with open(self.firmware_path, 'rb') as f:
                data = f.read()
            
            parser = uefi_firmware.AutoParser(data)
            if parser.type() != 'unknown':
                firmware = parser.parse()
                
                # Capture structure info
                structure['type'] = parser.type()
                structure['info'] = self._capture_firmware_info(firmware)
                
                # Extract components if requested
                if self.verbose:
                    self._extract_firmware_components(firmware)
                
                logger.info(f"Successfully parsed firmware structure")
            else:
                logger.warning("Could not parse firmware structure")
        except Exception as e:
            logger.error(f"Error parsing firmware: {e}")
        
        return structure

    def _capture_firmware_info(self, firmware) -> Dict:
        """Capture firmware information recursively"""
        info = {}
        
        if hasattr(firmware, 'showinfo'):
            # Capture to string (simplified - in real implementation would parse output)
            import io
            from contextlib import redirect_stdout
            
            f = io.StringIO()
            with redirect_stdout(f):
                firmware.showinfo()
            info['dump'] = f.getvalue()
        
        # Extract volumes if available
        if hasattr(firmware, 'volumes'):
            info['volume_count'] = len(firmware.volumes)
        
        return info

    def _extract_firmware_components(self, firmware):
        """
        Extract all firmware components to files [citation:2][citation:7]
        """
        if hasattr(firmware, 'dump'):
            extract_dir = self.components_dir / 'extracted'
            extract_dir.mkdir(exist_ok=True)
            
            # Use firmware.dump() to extract all components
            try:
                # Save current directory
                old_cwd = os.getcwd()
                os.chdir(extract_dir)
                
                # Dump components
                firmware.dump()
                
                os.chdir(old_cwd)
                logger.info(f"Extracted components to: {extract_dir}")
            except Exception as e:
                logger.error(f"Error extracting components: {e}")

    def scan_with_chipsec(self, use_chipsec: bool = True) -> Dict:
        """
        Scan firmware using CHIPSEC tools if available [citation:2]
        
        Returns:
            Dictionary with scan results
        """
        chipsec_results = {
            'threat_scan': None,
            'efi_inventory': None,
            'spi_descriptor': None
        }
        
        if not use_chipsec:
            return chipsec_results
        
        # Check if chipsec is available
        chipsec_available = self._check_chipsec_available()
        if not chipsec_available:
            logger.warning("CHIPSEC not found in PATH. Install from: https://github.com/chipsec/chipsec")
            return chipsec_results
        
        try:
            # Step 1: Scan for known threats [citation:2]
            logger.info("Running CHIPSEC threat scan...")
            threat_output = self._run_chipsec_threat_scan()
            if threat_output:
                chipsec_results['threat_scan'] = threat_output
                self._parse_chipsec_threats(threat_output)
            
            # Step 2: Generate EFI inventory [citation:2]
            logger.info("Generating EFI executable inventory...")
            inventory = self._run_chipsec_inventory()
            if inventory:
                chipsec_results['efi_inventory'] = inventory
            
            # Step 3: Parse SPI flash descriptor if possible
            logger.info("Parsing SPI flash descriptor...")
            spi_desc = self._run_spi_descriptor_parse()
            if spi_desc:
                chipsec_results['spi_descriptor'] = spi_desc
                
        except Exception as e:
            logger.error(f"Error during CHIPSEC scan: {e}")
        
        return chipsec_results

    def _check_chipsec_available(self) -> bool:
        """Check if chipsec_main is available"""
        try:
            result = subprocess.run(
                ['chipsec_main', '--version'],
                capture_output=True,
                text=True,
                timeout=5
            )
            return result.returncode == 0
        except (subprocess.SubprocessError, FileNotFoundError):
            return False

    def _run_chipsec_threat_scan(self) -> Optional[str]:
        """
        Run chipsec_main with scan_blocked module [citation:2]
        
        Returns:
            Output as string or None if failed
        """
        try:
            cmd = [
                'chipsec_main',
                '-i',  # Ignore platform
                '-n',  # No kernel driver
                '-m', 'tools.uefi.scan_blocked',
                '-a', str(self.firmware_path)
            ]
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=60  # 1 minute timeout
            )
            
            if result.returncode == 0 or "WARNING" in result.stdout:
                # Save output to file
                output_file = self.output_dir / 'chipsec_threat_scan.txt'
                with open(output_file, 'w') as f:
                    f.write(result.stdout)
                    if result.stderr:
                        f.write("\n--- STDERR ---\n")
                        f.write(result.stderr)
                
                logger.info(f"CHIPSEC threat scan saved to: {output_file}")
                return result.stdout
            else:
                logger.warning(f"CHIPSEC scan returned non-zero: {result.returncode}")
                return None
                
        except subprocess.TimeoutExpired:
            logger.error("CHIPSEC scan timed out")
            return None
        except Exception as e:
            logger.error(f"Error running CHIPSEC: {e}")
            return None

    def _run_chipsec_inventory(self) -> Optional[Dict]:
        """
        Generate EFI executable inventory using scan_image module [citation:2]
        
        Returns:
            Dictionary with inventory or None
        """
        inventory_file = self.output_dir / 'efi_inventory.json'
        
        try:
            cmd = [
                'chipsec_main',
                '-i', '-n',
                '-m', 'tools.uefi.scan_image',
                '-a', f'generate,{inventory_file},{self.firmware_path}'
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            if inventory_file.exists():
                with open(inventory_file, 'r') as f:
                    inventory = json.load(f)
                logger.info(f"Generated EFI inventory with {len(inventory)} entries")
                return inventory
            else:
                return None
                
        except Exception as e:
            logger.error(f"Error generating inventory: {e}")
            return None

    def _run_spi_descriptor_parse(self) -> Optional[str]:
        """
        Parse SPI flash descriptor using chipsec_util [citation:2]
        
        Returns:
            Output as string or None
        """
        try:
            # Need to guess platform - try common ones
            platforms = ['SKL', 'KBL', 'CFL', 'ICL', 'TGL', 'ADL']
            
            for platform in platforms:
                cmd = [
                    'chipsec_util', '-i', '-n',
                    '-p', platform,
                    'spidesc', str(self.firmware_path)
                ]
                
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                
                if "Flash Region" in result.stdout:
                    output_file = self.output_dir / f'spi_descriptor_{platform}.txt'
                    with open(output_file, 'w') as f:
                        f.write(result.stdout)
                    logger.info(f"SPI descriptor parsed with platform {platform}")
                    return result.stdout
            
            return None
            
        except Exception as e:
            logger.debug(f"Error parsing SPI descriptor: {e}")
            return None

    def _parse_chipsec_threats(self, output: str):
        """
        Parse CHIPSEC output for threat matches [citation:2]
        """
        import re
        
        # Look for threat patterns in output
        threat_patterns = [
            (r"match '([^']+)'", "match"),
            (r"found EFI binary matching '([^']+)'", "found"),
            (r"WARNING: (.+)", "warning")
        ]
        
        for pattern, pattern_type in threat_patterns:
            matches = re.findall(pattern, output)
            for match in matches:
                threat = {
                    'type': pattern_type,
                    'description': match,
                    'source': 'CHIPSEC'
                }
                
                # Try to add more context
                if match in self.KNOWN_THREATS:
                    threat.update(self.KNOWN_THREATS[match])
                
                if threat not in self.results['threats']:
                    self.results['threats'].append(threat)

    def scan_with_fwhunt(self, rules_dir: Optional[str] = None) -> Dict:
        """
        Scan using FwHunt rules if available [citation:3][citation:4]
        
        Args:
            rules_dir: Directory containing FwHunt YAML rules
            
        Returns:
            Dictionary with scan results
        """
        fwhunt_results = {}
        
        # Check if fwhunt-scan is installed
        try:
            import fwhunt_scan
            FWHUNT_AVAILABLE = True
        except ImportError:
            FWHUNT_AVAILABLE = False
            logger.warning("fwhunt-scan not installed. Install with: pip install fwhunt-scan")
            return fwhunt_results
        
        if not FWHUNT_AVAILABLE:
            return fwhunt_results
        
        try:
            from fwhunt_scan import UefiAnalyzer, UefiScanner
            
            # Initialize analyzer
            with open(self.firmware_path, 'rb') as f:
                firmware_data = f.read()
            
            analyzer = UefiAnalyzer(blob=firmware_data)
            
            # Get basic summary [citation:4]
            summary = analyzer.get_summary()
            fwhunt_results['summary'] = summary
            
            # Scan with rules if provided
            if rules_dir and Path(rules_dir).exists():
                rules = self._load_fwhunt_rules(rules_dir)
                if rules:
                    scanner = UefiScanner(analyzer, rules)
                    fwhunt_results['scan_results'] = scanner.result
                    
                    # Add to threats if found
                    if scanner.result.get('vulnerabilities'):
                        for vuln in scanner.result['vulnerabilities']:
                            self.results['threats'].append({
                                'type': 'FwHunt',
                                'description': vuln.get('name', 'Unknown'),
                                'rule': vuln.get('rule'),
                                'details': vuln
                            })
            
            analyzer.close()
            logger.info("FwHunt analysis completed")
            
        except Exception as e:
            logger.error(f"Error in FwHunt scan: {e}")
        
        return fwhunt_results

    def _load_fwhunt_rules(self, rules_dir: str) -> List:
        """Load FwHunt YAML rules from directory"""
        rules = []
        if not YAML_AVAILABLE:
            logger.warning("PyYAML not available for FwHunt rules")
            return rules
        
        try:
            from fwhunt_scan import UefiRule
            
            rules_path = Path(rules_dir)
            for rule_file in rules_path.glob('*.yml'):
                with open(rule_file, 'r') as f:
                    rule_content = yaml.safe_load(f)
                    if rule_content:
                        rules.append(UefiRule(rule_content))
            
            logger.info(f"Loaded {len(rules)} FwHunt rules from {rules_dir}")
        except Exception as e:
            logger.error(f"Error loading rules: {e}")
        
        return rules

    def extract_nvram_variables(self) -> List[Dict]:
        """
        Extract NVRAM variables from firmware [citation:9]
        
        Returns:
            List of NVRAM variables found
        """
        nvram_vars = []
        
        # Try using uefivars if available
        try:
            import subprocess
            result = subprocess.run(
                ['uefivars', '-i', 'edk2', '-o', 'json', '-I', str(self.firmware_path)],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0:
                try:
                    vars_data = json.loads(result.stdout)
                    nvram_vars = vars_data
                    
                    # Save to file
                    vars_file = self.output_dir / 'nvram_variables.json'
                    with open(vars_file, 'w') as f:
                        json.dump(vars_data, f, indent=2)
                    
                    logger.info(f"Extracted {len(vars_data)} NVRAM variables")
                except json.JSONDecodeError:
                    logger.warning("Could not parse uefivars output")
        except (subprocess.SubprocessError, FileNotFoundError):
            logger.debug("uefivars not available")
        
        return nvram_vars

    def check_secure_boot_config(self) -> Dict:
        """
        Check Secure Boot configuration [citation:9]
        
        Returns:
            Dictionary with Secure Boot status
        """
        secure_boot = {
            'variables_present': [],
            'variables_missing': [],
            'status': 'unknown'
        }
        
        # Check for critical Secure Boot variables in NVRAM
        found_vars = [v['name'] for v in self.results.get('nvram_vars', [])]
        
        for var in self.CRITICAL_NVRAM_VARS:
            if var in found_vars:
                secure_boot['variables_present'].append(var)
            else:
                secure_boot['variables_missing'].append(var)
        
        # Determine status
        if 'PK' in secure_boot['variables_present']:
            if 'db' in secure_boot['variables_present']:
                secure_boot['status'] = 'Secure Boot configured'
            else:
                secure_boot['status'] = 'PK present but db missing'
        else:
            secure_boot['status'] = 'Secure Boot not configured'
        
        return secure_boot

    def generate_report(self, format: str = 'json') -> Path:
        """
        Generate analysis report
        
        Args:
            format: 'json', 'html', or 'markdown'
            
        Returns:
            Path to generated report
        """
        if format == 'json':
            report_path = self.output_dir / 'analysis_report.json'
            with open(report_path, 'w') as f:
                json.dump(self.results, f, indent=2, default=str)
        
        elif format == 'markdown':
            report_path = self.output_dir / 'analysis_report.md'
            self._generate_markdown_report(report_path)
        
        elif format == 'html':
            report_path = self.output_dir / 'analysis_report.html'
            self._generate_html_report(report_path)
        
        else:
            raise ValueError(f"Unsupported format: {format}")
        
        logger.info(f"Report generated: {report_path}")
        return report_path

    def _generate_markdown_report(self, output_path: Path):
        """Generate markdown format report"""
        with open(output_path, 'w') as f:
            f.write(f"# UEFI Firmware Security Analysis Report\n\n")
            f.write(f"**Firmware:** {self.results['firmware']['path']}\n")
            f.write(f"**Size:** {self.results['firmware']['size']} bytes\n")
            f.write(f"**SHA256:** `{self.results['firmware']['sha256']}`\n")
            f.write(f"**Analysis Time:** {self.results['analysis_timestamp']}\n\n")
            
            f.write("## Threat Detection Results\n\n")
            if self.results['threats']:
                for threat in self.results['threats']:
                    f.write(f"### ⚠️ {threat.get('description', 'Unknown Threat')}\n")
                    f.write(f"- **Source:** {threat.get('source', 'Unknown')}\n")
                    if 'reference' in threat:
                        f.write(f"- **Reference:** {threat['reference']}\n")
                    f.write("\n")
            else:
                f.write("✅ No known threats detected\n\n")
            
            f.write("## Secure Boot Status\n\n")
            sb = self.results['secure_boot_status']
            f.write(f"**Status:** {sb.get('status', 'Unknown')}\n")
            f.write(f"**Present variables:** {', '.join(sb.get('variables_present', []))}\n")
            if sb.get('variables_missing'):
                f.write(f"**Missing variables:** {', '.join(sb['variables_missing'])}\n")
            
            f.write("\n## NVRAM Variables\n\n")
            f.write(f"Total: {len(self.results['nvram_vars'])}\n\n")
            
            f.write("## Warnings\n\n")
            for warning in self.results['warnings']:
                f.write(f"- {warning}\n")

    def _generate_html_report(self, output_path: Path):
        """Generate HTML format report"""
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>UEFI Firmware Security Analysis</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; }}
        h1 {{ color: #333; }}
        .threat {{ background-color: #ffeeee; padding: 10px; margin: 10px 0; border-left: 4px solid #ff0000; }}
        .secure {{ background-color: #eeffee; padding: 10px; margin: 10px 0; border-left: 4px solid #00ff00; }}
        .warning {{ background-color: #ffffcc; padding: 10px; margin: 10px 0; border-left: 4px solid #ffcc00; }}
        pre {{ background-color: #f5f5f5; padding: 10px; overflow-x: auto; }}
    </style>
</head>
<body>
    <h1>UEFI Firmware Security Analysis Report</h1>
    <h2>Firmware Information</h2>
    <pre>{json.dumps(self.results['firmware'], indent=2)}</pre>
    
    <h2>Threat Detection</h2>
    <div class="{'threat' if self.results['threats'] else 'secure'}">
    {self._threats_to_html()}
    </div>
    
    <h2>Secure Boot Configuration</h2>
    <pre>{json.dumps(self.results['secure_boot_status'], indent=2)}</pre>
    
    <h2>Full Results</h2>
    <pre>{json.dumps(self.results, indent=2, default=str)}</pre>
</body>
</html>"""
        
        with open(output_path, 'w') as f:
            f.write(html)

    def _threats_to_html(self) -> str:
        """Convert threats to HTML"""
        if not self.results['threats']:
            return "<p>✅ No threats detected</p>"
        
        html = ""
        for threat in self.results['threats']:
            html += f"<div class='threat'>"
            html += f"<h3>⚠️ {threat.get('description', 'Unknown')}</h3>"
            html += f"<p><strong>Source:</strong> {threat.get('source', 'Unknown')}</p>"
            if 'reference' in threat:
                html += f"<p><strong>Reference:</strong> {threat['reference']}</p>"
            html += "</div>"
        
        return html

    def run_full_analysis(self, use_chipsec: bool = True, 
                         fwhunt_rules: Optional[str] = None) -> Dict:
        """
        Run complete firmware analysis pipeline
        
        Returns:
            Complete results dictionary
        """
        logger.info("=" * 60)
        logger.info("Starting full UEFI firmware analysis")
        logger.info("=" * 60)
        
        # Step 1: Detect firmware type
        logger.info("\n[Step 1] Detecting firmware type...")
        self.results['firmware']['type'] = self.detect_firmware_type()
        
        # Step 2: Parse structure
        logger.info("\n[Step 2] Parsing firmware structure...")
        self.results['structure'] = self.parse_firmware_structure()
        
        # Step 3: Run CHIPSEC scans
        logger.info("\n[Step 3] Running CHIPSEC scans...")
        self.results['chipsec'] = self.scan_with_chipsec(use_chipsec)
        
        # Step 4: Run FwHunt scans
        logger.info("\n[Step 4] Running FwHunt scans...")
        self.results['fwhunt'] = self.scan_with_fwhunt(fwhunt_rules)
        
        # Step 5: Extract NVRAM variables
        logger.info("\n[Step 5] Extracting NVRAM variables...")
        self.results['nvram_vars'] = self.extract_nvram_variables()
        
        # Step 6: Check Secure Boot config
        logger.info("\n[Step 6] Checking Secure Boot configuration...")
        self.results['secure_boot_status'] = self.check_secure_boot_config()
        
        # Step 7: Generate reports
        logger.info("\n[Step 7] Generating reports...")
        self.generate_report('json')
        self.generate_report('markdown')
        self.generate_report('html')
        
        # Summary
        logger.info("=" * 60)
        logger.info("Analysis Complete!")
        logger.info(f"Threats found: {len(self.results['threats'])}")
        logger.info(f"NVRAM variables: {len(self.results['nvram_vars'])}")
        logger.info(f"Results saved to: {self.output_dir}")
        logger.info("=" * 60)
        
        return self.results


def main():
    """Command-line interface"""
    parser = argparse.ArgumentParser(
        description="UEFI Firmware Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s firmware.bin
  %(prog)s firmware.rom -o ./results -v
  %(prog)s firmware.fd --no-chipsec --fwhunt-rules ./rules
  %(prog)s firmware.cap --quick
        """
    )
    
    parser.add_argument('firmware', help='Path to firmware image')
    parser.add_argument('-o', '--output', help='Output directory')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    parser.add_argument('--no-chipsec', action='store_true', help='Disable CHIPSEC scans')
    parser.add_argument('--fwhunt-rules', help='Directory with FwHunt YAML rules')
    parser.add_argument('--quick', action='store_true', help='Quick scan (skip deep analysis)')
    parser.add_argument('--format', choices=['json', 'markdown', 'html'], 
                       default='all', help='Report format')
    
    args = parser.parse_args()
    
    try:
        # Initialize scanner
        scanner = UEFIFirmwareScanner(
            firmware_path=args.firmware,
            output_dir=args.output,
            verbose=args.verbose
        )
        
        if args.quick:
            # Quick scan - just basic info
            logger.info("Running quick scan...")
            scanner.results['firmware']['type'] = scanner.detect_firmware_type()
            scanner.generate_report(args.format if args.format != 'all' else 'json')
        else:
            # Full analysis
            scanner.run_full_analysis(
                use_chipsec=not args.no_chipsec,
                fwhunt_rules=args.fwhunt_rules
            )
        
    except Exception as e:
        logger.error(f"Fatal error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()

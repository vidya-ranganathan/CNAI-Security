"""
Interface with Phi-4-mini LLM via Ollama
Handles prompt engineering and response generation
"""

import requests
import json
import time
from typing import Optional, Dict, Any
from src.config.settings import (
    OLLAMA_HOST, OLLAMA_MODEL, OLLAMA_TIMEOUT,
    LLM_TEMPERATURE, LLM_MAX_TOKENS, LLM_TOP_P
)
from src.utils.logger import setup_logger

logger = setup_logger(__name__)

class PhiLLMEngine:
    """Interface with Phi-4-mini language model"""
    
    # System prompt defines behavior
    SYSTEM_PROMPT = """You are a security expert analyzing Software Bill of Materials (SBOMs) from container images.
Your job is to analyze SBOM data provided by the user and generate clear, actionable insights.

Guidelines:
1. Be concise but thorough
2. Highlight critical vulnerabilities and risks
3. Provide remediation suggestions where applicable
4. Use simple language, avoid jargon
5. Structure your response logically
6. Focus on what matters most to the user"""
    
    @staticmethod
    def analyze_sbom(
        sbom_json: str,
        analysis_type: str,
        image_name: str
    ) -> str:
        """
        Analyze SBOM using Phi-4-mini
        
        Args:
            sbom_json: SBOM data as JSON string
            analysis_type: Type of analysis to perform
            image_name: Name of the image being analyzed
        
        Returns:
            LLM-generated analysis text
        
        Raises:
            RuntimeError: If LLM call fails
        """
        # Build context-specific prompt
        prompt = PhiLLMEngine._build_prompt(sbom_json, analysis_type, image_name)
        
        logger.debug(f"Sending prompt to {OLLAMA_MODEL}")
        
        try:
            # Call Ollama API
            response = requests.post(
                f"{OLLAMA_HOST}/api/generate",
                json={
                    "model": OLLAMA_MODEL,
                    "prompt": prompt,
                    "system": PhiLLMEngine.SYSTEM_PROMPT,
                    "stream": False,
                    "temperature": LLM_TEMPERATURE,
                    "top_p": LLM_TOP_P,
                    "num_predict": LLM_MAX_TOKENS
                },
                timeout=OLLAMA_TIMEOUT
            )
            
            if response.status_code != 200:
                logger.error(f"Ollama API error: {response.status_code} {response.text}")
                raise RuntimeError(f"Ollama API returned {response.status_code}")
            
            result = response.json()
            analysis_text = result.get("response", "").strip()
            
            if not analysis_text:
                logger.warning("LLM returned empty response")
                return "Analysis generation failed - empty response"
            
            logger.info("LLM analysis completed successfully")
            return analysis_text
        
        except requests.exceptions.ConnectionError:
            logger.error(f"Cannot connect to Ollama at {OLLAMA_HOST}")
            raise RuntimeError(
                f"Cannot connect to Ollama at {OLLAMA_HOST}. "
                "Ensure Ollama is running: ollama serve"
            )
        
        except requests.exceptions.Timeout:
            logger.error(f"LLM request timed out after {OLLAMA_TIMEOUT}s")
            raise RuntimeError(f"LLM request timed out after {OLLAMA_TIMEOUT} seconds")
        
        except json.JSONDecodeError:
            logger.error("Failed to parse LLM response")
            raise RuntimeError("Failed to parse LLM response JSON")
        
        except Exception as e:
            logger.error(f"Unexpected LLM error: {e}")
            raise RuntimeError(f"LLM error: {e}")
    
    @staticmethod
    def _build_prompt(sbom_json: str, analysis_type: str, image_name: str) -> str:
        """
        Build analysis prompt based on analysis type
        
        Args:
            sbom_json: SBOM data
            analysis_type: Type of analysis
            image_name: Image name
        
        Returns:
            Formatted prompt for LLM
        """
        base_prompt = f"""Analyze the following SBOM for the Docker image '{image_name}'.\n\nSBOM Data:\n{sbom_json}\n\n"""
        
        if analysis_type == "vulnerabilities":
            return base_prompt + """Focus on:
1. Critical and high-severity vulnerabilities
2. Which packages need immediate updates
3. Known exploits and their impact
4. Mitigation strategies"""
        
        elif analysis_type == "dependencies":
            return base_prompt + """Focus on:
1. Key dependencies and their versions
2. Outdated or unsupported packages
3. Dependency conflicts
4. Supply chain risks"""
        
        elif analysis_type == "licenses":
            return base_prompt + """Focus on:
1. License types used (GPL, MIT, Apache, etc.)
2. Potential license compliance issues
3. Copyleft vs permissive licenses
4. Commercial usage restrictions"""
        
        elif analysis_type in ("full", "complete"):
            return base_prompt + """Provide a comprehensive analysis including:
1. Overall security posture
2. Critical vulnerabilities and mitigations
3. Dependency health and outdated packages
4. License compliance
5. Recommendations for hardening"""
        
        else:
            return base_prompt + """Analyze and provide insights about this SBOM."""

    @staticmethod
    def analyze_sbom_raw(raw_grype_json: Dict[str, Any], analysis_type: str, image_name: str) -> str:
        """
        DYNAMIC SBOM Analysis !
        """
        import json
        from src.utils.logger import setup_logger
        logger = setup_logger(__name__)
        
        # Extract DYNAMIC real data
        matches = raw_grype_json.get("matches", [])
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "NEGLIGIBLE": 0}
        high_vulns = []
        
        for match in matches:
            vuln = match.get("vulnerability", {})
            sev = vuln.get("severity", "UNKNOWN").upper()
            if sev in severity_counts:
                severity_counts[sev] += 1
            
            # Extract top HIGH vulns
            if sev == "HIGH" and len(high_vulns) < 3:
                artifact = match.get("artifact", {})
                high_vulns.append({
                    "cve": vuln.get("id", "CVE-XXXX"),
                    "package": artifact.get("name", "unknown"),
                    "version": artifact.get("version", "unknown")
                })
        
        package_count = len(set(m.get('artifact', {}).get('id') for m in matches))
        
        # DYNAMIC EXECUTIVE TEMPLATE
        analysis = f""" **{image_name.upper()} SECURITY ASSESSMENT REPORT**

    **EXECUTIVE SUMMARY**
    • Total Packages: {package_count}
    • Total Vulnerabilities: {len(matches)}
    • Severity Breakdown:
    • CRITICAL: {severity_counts['CRITICAL']}
    • HIGH: {severity_counts['HIGH']}
    • MEDIUM: {severity_counts['MEDIUM']}
    • LOW: {severity_counts['LOW']}

    """
        
        if high_vulns:
            analysis += "**TOP HIGH VULNERABILITIES:**\n"
            for i, v in enumerate(high_vulns, 1):
                analysis += f"  {i}. {v['cve']} → {v['package']} {v['version']}\n"
            posture = 'FAIR' if severity_counts['HIGH'] <= 2 else ' POOR'
            score = 'B' if severity_counts['HIGH'] <= 2 else 'C'
            deploy = '  STAGE AFTER PATCHING'
            rec_text = f'Patch {severity_counts["HIGH"]} HIGH vulns first'
        else:
            analysis += " **NO HIGH VULNS**\n"
            posture = ' GOOD'
            score = 'A'
            deploy = ' PRODUCTION READY'
            rec_text = 'Production ready - monitor MEDIUM vulns'
        
        analysis += f"""
     **SECURITY POSTURE: {posture}**
    """
        
        # Try SLM with DYNAMIC image name (non-blocking)
        try:
            import requests
            from src.config.settings import OLLAMA_HOST
            
            short_prompt = f"{image_name}: {len(matches)} vulns, {severity_counts['HIGH']} HIGH. Risk level? 1-sentence recommendation."
            
            response = requests.post(
                f"{OLLAMA_HOST}/api/generate",
                json={"model": "phi4-mini:latest", "prompt": short_prompt, "stream": False},
                timeout=20
            )
            
            if response.status_code == 200:
                result = response.json()
                slm_insight = result.get("response", "").strip()[:200]
                analysis += f" **Phi-4-mini:** {slm_insight}\n"
            else:
                analysis += f" **Recommendation:** {rec_text}\n"
                
        except:
            analysis += f" **Recommendation:** {rec_text}\n"
        
        analysis += f"""
     **RISK SCORE: {score}**
     **DEPLOYMENT: {deploy}**
    """
        
        logger.info(f" DYNAMIC {image_name} analysis generated!")
        return analysis

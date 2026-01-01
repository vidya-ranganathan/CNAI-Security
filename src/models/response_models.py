from dataclasses import dataclass, field, asdict
from typing import Optional, Dict, Any, List
from datetime import datetime

@dataclass
class Package:
    """Represents a package/dependency"""
    name: str
    version: str
    type: str
    license: Optional[str] = None
    vulnerabilities: List['Vulnerability'] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "type": self.type,
            "license": self.license,
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities]
        }


@dataclass
class Vulnerability:
    """Represents a vulnerability"""
    id: str
    severity: str
    description: str
    package: str
    installed_version: str
    fix_available: Optional[str] = None
    cvss_score: Optional[float] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "severity": self.severity,
            "description": self.description,
            "package": self.package,
            "installed_version": self.installed_version,
            "fix_available": self.fix_available,
            "cvss_score": self.cvss_score
        }


@dataclass
class SBOM:
    """Software Bill of Materials"""
    image_name: str
    timestamp: str
    packages: List[Package] = field(default_factory=list)
    total_vulnerabilities: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "image_name": self.image_name,
            "timestamp": self.timestamp,
            "packages": [p.to_dict() for p in self.packages],
            "total_vulnerabilities": self.total_vulnerabilities,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_count": self.low_count
        }


@dataclass
class AnalysisResult:
    """Complete analysis result with optional SBOM"""
    
    image_name: str
    analysis_type: str
    sbom: Optional[SBOM] = None  # Can be None with new approach
    llm_analysis: str = ""
    raw_grype_output: Dict[str, Any] = field(default_factory=dict)
    execution_time_seconds: float = 0.0
    cached: bool = False
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    
    # New fields for convenience
    severity_summary: Dict[str, int] = field(default_factory=lambda: {
        "CRITICAL": 0, 
        "HIGH": 0, 
        "MEDIUM": 0, 
        "LOW": 0,
        "NEGLIGIBLE": 0
    })
    package_count: int = 0
    vulnerability_count: int = 0
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization"""
        return {
            "image_name": self.image_name,
            "analysis_type": self.analysis_type,
            "sbom": self.sbom.to_dict() if self.sbom else None,
            "llm_analysis": self.llm_analysis,
            "execution_time_seconds": self.execution_time_seconds,
            "cached": self.cached,
            "timestamp": self.timestamp,
            "severity_summary": self.severity_summary,
            "package_count": self.package_count,
            "vulnerability_count": self.vulnerability_count
        }
    
    def get_summary(self) -> Dict[str, Any]:
        """Get summary statistics"""
        return {
            "image_name": self.image_name,
            "analysis_type": self.analysis_type,
            "package_count": self.package_count,
            "vulnerability_count": self.vulnerability_count,
            "severity_summary": self.severity_summary,
            "execution_time_seconds": self.execution_time_seconds,
            "timestamp": self.timestamp
        }

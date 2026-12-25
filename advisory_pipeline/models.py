"""Shared data types. Standard library only."""
from dataclasses import asdict, dataclass, field
from enum import Enum


class Status(str, Enum):
    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"          # proven by version comparison
    PROPOSED_SAFE = "proposed_safe"        # agent has checked evidence, a human must agree
    NEEDS_REVIEW = "needs_review"          # we do not know, so we say so
    FALSE_ALARM = "false_alarm"            # needed review, and a person ruled it out


@dataclass
class AffectedRange:
    """One affected span of versions. `parseable=False` means the source gave
    something we do not understand, which blocks any "not affected" answer."""
    package: str
    ecosystem: str = ""                    # "npm", "pypi" or "" when the source does not say
    start: str = ""
    start_inclusive: bool = True
    end: str = ""
    end_inclusive: bool = False
    exact: str = ""
    parseable: bool = True
    fixed: str = ""                        # first version the source lists as not affected


@dataclass
class Advisory:
    id: str
    source: str                            # nvd | github
    title: str
    url: str = ""
    published: str = ""
    summary: str = ""
    severity: str = ""
    ranges: list = field(default_factory=list)
    conditional: bool = False              # depends on platform or configuration
    unresolved: str = ""                   # why a human must read it, if set
    cve: str = ""                          # CVE for an advisory that has its own ID
    cvss_score: float = 0.0                # 0.0 means the source gives no score
    cvss_vector: str = ""
    cwes: list = field(default_factory=list)
    references: list = field(default_factory=list)

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, d):
        d = dict(d)
        d["ranges"] = [AffectedRange(**r) for r in d.get("ranges", [])]
        return cls(**d)


@dataclass
class Dependency:
    name: str
    ecosystem: str
    version: str = ""                      # exact resolved version, if known
    declared: str = ""                     # range from the manifest, if not resolved
    direct: bool = False
    dependents: list = field(default_factory=list)
    dev: bool = False                      # only used by development tools


@dataclass
class Project:
    name: str
    path: str
    dependencies: list = field(default_factory=list)
    warnings: list = field(default_factory=list)


@dataclass
class Finding:
    advisory_id: str
    project: str
    package: str
    version: str
    status: Status
    tier: int
    reason: str
    severity: str = ""
    url: str = ""
    evidence: list = field(default_factory=list)
    source: str = ""
    decision: dict = None                  # set when a person marked it true or false
    ecosystem: str = ""
    direct: bool = False
    dev: bool = False
    via: list = field(default_factory=list)   # packages that bring it in

    @property
    def key(self):
        return f"{self.advisory_id}|{self.project}|{self.package}|{self.version}"

    def to_dict(self):
        d = asdict(self)
        d["status"] = self.status.value
        return d

    @classmethod
    def from_dict(cls, d):
        return cls(**{**d, "status": Status(d["status"])})

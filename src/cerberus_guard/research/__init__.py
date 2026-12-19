"""Research engine: ingest cited threat intel, synthesize candidate skills, validate them by
reproduction in a range, promote (under human review) into the live skill library, and digest
each cycle. A subsystem that feeds the Test-Suite team — not a fourth team."""

from .engine import CycleResult, ResearchPaths, run_cycle
from .ingest import FileSource, HttpSourceStub, Source, StaticSource, ingest
from .promote import promote, to_skill_markdown
from .schema import Candidate, CandidateStatus, ItemKind, RawItem
from .synthesize import synthesize
from .validate import probe_backed_check, validate, validate_all

__all__ = [
    "Candidate", "CandidateStatus", "CycleResult", "FileSource", "HttpSourceStub", "ItemKind",
    "RawItem", "ResearchPaths", "Source", "StaticSource", "ingest", "probe_backed_check",
    "promote", "run_cycle", "synthesize", "to_skill_markdown", "validate", "validate_all",
]

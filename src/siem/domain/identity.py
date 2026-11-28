"""Conservative, versioned identity resolution shared by ETL consumers.

The resolver deliberately performs no fuzzy or transliteration-positive match.
Normalization only removes presentation differences; equivalence is declared by
the dictionary and ambiguous keys remain visible to callers.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from importlib.resources import files
from pathlib import Path
import re
import unicodedata
from typing import Any, Mapping

from .contracts import ResolutionStatus


@dataclass(frozen=True)
class ResolutionContext:
    vendor_ref: str | None = None
    language: str | None = None


@dataclass(frozen=True)
class IdentityResolution:
    raw_name: str
    normalized_key: str
    status: ResolutionStatus
    entity_ref: str | None
    candidate_refs: tuple[str, ...]
    reason_codes: tuple[str, ...]
    dictionary_version: str


@dataclass(frozen=True)
class IdentityDictionary:
    version: str
    entities: Mapping[str, Mapping[str, Any]]
    aliases: tuple[Mapping[str, Any], ...]
    relations: tuple[Mapping[str, Any], ...]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "IdentityDictionary":
        if value.get("schema_version") != "siem-identity/1.0":
            raise ValueError("unsupported identity dictionary schema")
        version = value.get("dictionary_version")
        if not isinstance(version, str) or not version:
            raise ValueError("dictionary_version is required")
        entities: dict[str, Mapping[str, Any]] = {}
        for entity in value.get("entities", []):
            entity_id = entity.get("id")
            if not isinstance(entity_id, str) or not entity_id:
                raise ValueError("each entity requires an explicit id")
            if entity_id in entities:
                raise ValueError("duplicate entity id: " + entity_id)
            entities[entity_id] = entity
        aliases = tuple(value.get("aliases", []))
        for alias in aliases:
            if alias.get("entity_ref") not in entities:
                raise ValueError("alias references unknown entity: " + str(alias))
            expected = normalize_identity(alias.get("surface", ""))
            if alias.get("normalized_key") != expected:
                raise ValueError("alias normalized_key mismatch: " + str(alias.get("id")))
        relations = tuple(value.get("relations", []))
        for relation in relations:
            if relation.get("from_ref") not in entities or relation.get("to_ref") not in entities:
                raise ValueError("relation references unknown entity")
        return cls(version=version, entities=entities, aliases=aliases, relations=relations)

    @classmethod
    def load(cls, path: str | Path) -> "IdentityDictionary":
        with Path(path).open("r", encoding="utf-8") as stream:
            return cls.from_dict(json.load(stream))


def normalize_identity(value: str) -> str:
    """Normalize presentation only; the operation is idempotent."""
    if not isinstance(value, str):
        raise TypeError("identity value must be a string")
    normalized = unicodedata.normalize("NFKC", value).casefold().replace("ё", "е")
    normalized = re.sub(r"(?<!\w)1c(?!\w)", "1с", normalized)
    # Keep language-significant tokens such as C++, C# and dots in versions.
    normalized = re.sub(r"[‐‑‒–—−_-]+", "-", normalized)
    normalized = re.sub(r"\s*-\s*", "-", normalized)
    normalized = re.sub(r"[^\w\s.+#:-]", " ", normalized)
    return re.sub(r"\s+", " ", normalized).strip()


def resolve_name(raw_name: str, context: ResolutionContext | Mapping[str, Any] | None,
                 dictionary: IdentityDictionary) -> IdentityResolution:
    key = normalize_identity(raw_name)
    if context is None:
        context = ResolutionContext()
    elif not isinstance(context, ResolutionContext):
        context = ResolutionContext(vendor_ref=context.get("vendor_ref"),
                                    language=context.get("language"))
    candidates: list[str] = []
    for alias in dictionary.aliases:
        if alias["normalized_key"] != key:
            continue
        alias_context = alias.get("context") or {}
        required_vendor = alias_context.get("vendor_ref")
        required_language = alias_context.get("language")
        if required_vendor and required_vendor != context.vendor_ref:
            continue
        if required_language and required_language != context.language:
            continue
        candidates.append(alias["entity_ref"])
    candidates = list(dict.fromkeys(candidates))
    if len(candidates) == 1:
        status, entity, reasons = ResolutionStatus.RESOLVED, candidates[0], ("dictionary_alias",)
        output_candidates: tuple[str, ...] = ()
    elif candidates:
        status, entity, reasons = ResolutionStatus.AMBIGUOUS, None, ("multiple_dictionary_candidates",)
        output_candidates = tuple(candidates)
    else:
        status, entity, reasons = ResolutionStatus.UNRESOLVED, None, ("not_in_dictionary",)
        output_candidates = ()
    return IdentityResolution(raw_name, key, status, entity, output_candidates, reasons,
                              dictionary.version)


def unresolved_queue(resolutions: list[IdentityResolution]) -> list[dict[str, Any]]:
    """Produce deterministic diagnostics without silently dropping names."""
    rows = [{"raw_name": item.raw_name, "normalized_key": item.normalized_key,
             "status": item.status.value, "candidate_refs": list(item.candidate_refs),
             "reason_codes": list(item.reason_codes),
             "dictionary_version": item.dictionary_version}
            for item in resolutions if item.status != ResolutionStatus.RESOLVED]
    return sorted(rows, key=lambda row: (row["normalized_key"], row["raw_name"]))


# Numeric suffixes have release semantics for these software products. For other
# names (e.g. DES-2108, Office 365) the complete dictionary identity takes priority.
_SOFTWARE_RELEASE_ROOTS = frozenset({
    'product:catalog-0113',  # BIND
    'product:legacy-006',  # Dallas Lock
    'product:catalog-0278',  # Dr.Web Enterprise Security Suite
    'product:catalog-0455',  # Kaspersky Industrial CyberSecurity for Networks
    'product:legacy-024', 'product:catalog-0682',  # Exchange
    'product:catalog-0743', 'product:catalog-0838', 'product:legacy-029',  # MySQL, PostgreSQL, SQL Server
    'product:catalog-0813', 'product:catalog-0927', 'product:catalog-1143',  # ParsecNET, Secret Net
    'product:catalog-0971', 'product:catalog-1017', 'product:catalog-1032',  # SEP, UserGate, ViPNet
    'product:legacy-040', 'product:legacy-042',  # VMware ESXi, ROSA Virtualization
    'product:1c-enterprise', 'product:microsoft-windows-server',
    'product:microsoft-windows',
    'product:legacy-001', 'product:catalog-0005', 'product:1c-zup',
    'product:legacy-005', 'product:legacy-022', 'product:legacy-023',
    'product:catalog-0040', 'product:catalog-0349', 'product:legacy-019',
    'product:legacy-017', 'product:catalog-0483', 'product:legacy-026',
    'product:catalog-0786', 'product:catalog-0886', 'product:catalog-0958',
    'product:catalog-1021', 'product:security-code-continent-4',
    'product:cyberprotect-cyber-backup',
})
_RELEASE_SUFFIX = re.compile(r'(.+?)[\s-]+(\d+(?:\.\d+)*(?:\s+r2|-[кk])?)$', re.IGNORECASE)


@dataclass(frozen=True)
class SourceRequest:
    identity: IdentityResolution
    version: str | None
    release_ref: str | None = None


def _resolve_questionnaire_name(name: str, dictionary: IdentityDictionary) -> IdentityResolution:
    match = resolve_name(name, None, dictionary)
    if match.status == ResolutionStatus.UNRESOLVED and match.normalized_key.startswith(('1с:', '1с-')):
        canonical = resolve_name('1с ' + match.normalized_key[3:].lstrip(), None, dictionary)
        if canonical.entity_ref or canonical.candidate_refs:
            return IdentityResolution(name, match.normalized_key, canonical.status,
                                      canonical.entity_ref, canonical.candidate_refs,
                                      ('questionnaire_1c_separator',), dictionary.version)
    shorthand = {
        'windows': 'Microsoft Windows', 'ms windows': 'Microsoft Windows', 'winodws': 'Microsoft Windows',
        'winevent': 'windows event logs', 'wineventlog': 'windows event logs',
        'sysmon': 'Windows Sysmon',
        'windows server': 'Microsoft Windows Server', 'ms windows server': 'Microsoft Windows Server',
    }.get(match.normalized_key)
    if match.status == ResolutionStatus.UNRESOLVED and shorthand:
        canonical = resolve_name(shorthand, None, dictionary)
        if canonical.entity_ref:
            return IdentityResolution(name, match.normalized_key, canonical.status,
                                      canonical.entity_ref, (), ('questionnaire_windows_alias',),
                                      dictionary.version)
    return match


def resolve_source_request(name: str, version: str | None, dictionary: IdentityDictionary) -> SourceRequest:
    """Resolve a questionnaire product and its release, independent of field layout."""
    exact = _resolve_questionnaire_name(name, dictionary)
    version = (version or '').strip() or None
    original = SourceRequest(exact, version)
    if exact.candidate_refs:
        return original

    # A reviewed child of a family may itself be a named generation (Континент 4).
    # A hardware model-to-family relation has no such meaning.
    for link in dictionary.relations:
        child, parent = link['from_ref'], link['to_ref']
        if link['relation'] != 'member_of' or exact.entity_ref not in (child, parent):
            continue
        child_name = dictionary.entities[child]['display_name']
        parts = _RELEASE_SUFFIX.fullmatch(normalize_identity(child_name))
        if not parts or resolve_name(parts[1], None, dictionary).entity_ref != parent:
            continue
        if exact.entity_ref == child or (version and (version == parts[2] or version.startswith(parts[2]+'.'))):
            return SourceRequest(resolve_name(child_name, None, dictionary), version or parts[2])

    # Keep an explicitly named software release available as direct evidence.
    # Both spellings first consult the same base product. No vendor evidence is
    # transferred between products simply because they have similar names.
    parts = _RELEASE_SUFFIX.fullmatch(normalize_identity(name))
    base = _resolve_questionnaire_name(parts[1], dictionary) if parts else exact
    if parts and base.entity_ref in _SOFTWARE_RELEASE_ROOTS:
        if version and normalize_identity(version) != parts[2] and not normalize_identity(version).startswith(parts[2]+'.'):
            return original
        version = version or parts[2]
    elif exact.entity_ref in _SOFTWARE_RELEASE_ROOTS:
        base = exact
        if parts and not version:
            version = parts[2]
    elif not exact.entity_ref and version:
        combined = resolve_name(f'{name} {version}', None, dictionary)
        if combined.entity_ref in _SOFTWARE_RELEASE_ROOTS:
            return SourceRequest(combined, version)
        return original
    else:
        return original
    if not version:
        return original
    combined = resolve_name(f"{dictionary.entities[base.entity_ref]['display_name']} {version}", None, dictionary)
    release_ref = combined.entity_ref if combined.entity_ref != base.entity_ref else None
    if base.entity_ref == 'product:microsoft-windows' and version in {'7', '10'} and not release_ref:
        release_ref = resolve_name('Windows 7, Windows 10', None, dictionary).entity_ref
    return SourceRequest(base, version, release_ref)


DEFAULT_DICTIONARY_RESOURCE = 'ontology/identity_dictionary.v6.json'


def load_default_dictionary() -> IdentityDictionary:
    """Load the packaged ontology, independent of checkout/current CWD."""
    resource = files('siem.domain').joinpath(DEFAULT_DICTIONARY_RESOURCE)
    with resource.open('r', encoding='utf-8') as stream:
        return IdentityDictionary.from_dict(json.load(stream))

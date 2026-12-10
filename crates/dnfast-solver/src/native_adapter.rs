// SPDX-License-Identifier: GPL-2.0-or-later
use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::{
    CandidatePackage, DependencyEdge, DependencyKind, PlanError, ResolvedAction, ResolvedOperation,
};
use dnfast_core::PackageSpec;

#[derive(Clone, Copy)]
enum PackageEvidenceRef<'a> {
    Complete(&'a dnfast_metadata::CompletePackage),
    Compact(&'a crate::NativePackageEvidence),
}

#[derive(Clone, Copy)]
enum RelationEvidenceRef<'a> {
    Complete(&'a [dnfast_metadata::Relation]),
    Compact(&'a [String]),
}

impl<'a> PackageEvidenceRef<'a> {
    fn nevra(self) -> String {
        match self {
            Self::Complete(package) => complete_nevra(package),
            Self::Compact(package) => format!(
                "{}-{}:{}-{}.{}",
                package.name, package.epoch, package.version, package.release, package.arch
            ),
        }
    }

    fn requires(self) -> RelationEvidenceRef<'a> {
        match self {
            Self::Complete(package) => RelationEvidenceRef::Complete(&package.requires),
            Self::Compact(package) => RelationEvidenceRef::Compact(&package.requires),
        }
    }

    fn recommends(self) -> RelationEvidenceRef<'a> {
        match self {
            Self::Complete(package) => RelationEvidenceRef::Complete(&package.recommends),
            Self::Compact(package) => RelationEvidenceRef::Compact(&package.recommends),
        }
    }

    fn supplements(self) -> RelationEvidenceRef<'a> {
        match self {
            Self::Complete(package) => RelationEvidenceRef::Complete(&package.supplements),
            Self::Compact(package) => RelationEvidenceRef::Compact(&package.supplements),
        }
    }

    fn enhances(self) -> RelationEvidenceRef<'a> {
        match self {
            Self::Complete(package) => RelationEvidenceRef::Complete(&package.enhances),
            Self::Compact(package) => RelationEvidenceRef::Compact(&package.enhances),
        }
    }
}

type ResolvedIdentity = (
    ResolvedOperation,
    String,
    Option<u64>,
    Option<String>,
    Option<String>,
);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAction {
    pub kind: String,
    pub repository: String,
    pub nevra: String,
    pub old_nevra: Option<String>,
    pub installed_instance: Option<u64>,
    pub installed_header_sha256: Option<String>,
    pub requested_spec: Option<PackageSpec>,
    pub requested_relation: bool,
    pub provenance: Option<crate::ActionProvenance>,
    pub transaction_counterpart_nevra: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeDecision {
    pub requiring_nevra: String,
    pub requiring_repo: String,
    pub requirement: dnfast_metadata::Relation,
    pub kind: DependencyKind,
    pub provider_nevra: String,
    pub provider_repo: String,
    pub provider_installed: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeSolveOutput {
    pub source_transcript_sha256: String,
    pub actions: Vec<NativeAction>,
    pub decisions: Vec<NativeDecision>,
    #[serde(default)]
    pub satisfied_specs: Vec<PackageSpec>,
}

impl NativeSolveOutput {
    pub fn from_native(
        result: dnfast_native::SolveResult,
        source_transcript_sha256: String,
        metadata: &[(&str, &dnfast_metadata::CompletePackage)],
        inventory: &dnfast_core::InstalledInventory,
    ) -> Result<Self, PlanError> {
        let metadata = metadata
            .iter()
            .map(|(repository, package)| (*repository, PackageEvidenceRef::Complete(package)))
            .collect::<Vec<_>>();
        Self::from_native_evidence(result, source_transcript_sha256, &metadata, inventory)
    }

    pub fn from_native_compact(
        result: dnfast_native::SolveResult,
        source_transcript_sha256: String,
        metadata: &[(&str, &crate::NativePackageEvidence)],
        inventory: &dnfast_core::InstalledInventory,
    ) -> Result<Self, PlanError> {
        let metadata = metadata
            .iter()
            .map(|(repository, package)| (*repository, PackageEvidenceRef::Compact(package)))
            .collect::<Vec<_>>();
        Self::from_native_evidence(result, source_transcript_sha256, &metadata, inventory)
    }

    fn from_native_evidence(
        result: dnfast_native::SolveResult,
        source_transcript_sha256: String,
        metadata: &[(&str, PackageEvidenceRef<'_>)],
        inventory: &dnfast_core::InstalledInventory,
    ) -> Result<Self, PlanError> {
        if result.actions.len() != result.repositories.len()
            || result.actions.len() != result.kinds.len()
            || result.actions.len() != result.obsoletes.len()
            || result.actions.len() != result.requested_specs.len()
            || result.actions.len() != result.requested_relation_kinds.len()
        {
            return Err(PlanError::Invalid("native action columns differ"));
        }
        let mut identities = BTreeMap::new();
        for (nevra, repo) in result.actions.iter().zip(&result.repositories) {
            // Reinstall deliberately has the same NEVRA on the selected
            // repository and in @System. Decision provenance names only
            // repository actions; installed providers are carried by the
            // explicit provider_installed bit below.
            if repo == "@System" {
                continue;
            }
            if identities.insert(nevra.clone(), repo.clone()).is_some() {
                return Err(PlanError::DuplicateAction(nevra.clone()));
            }
        }
        let mut metadata_index = HashMap::<&str, HashMap<String, _>>::new();
        for (repository, package) in metadata {
            metadata_index
                .entry(*repository)
                .or_default()
                .insert(package.nevra(), *package);
        }
        let raw = result
            .actions
            .into_iter()
            .zip(result.repositories)
            .zip(result.kinds)
            .zip(result.obsoletes)
            .zip(result.requested_specs)
            .zip(result.requested_relation_kinds)
            .map(
                |(
                    ((((nevra, repository), kind), transaction_counterpart_nevra), requested_spec),
                    requested_relation,
                )| {
                    Ok(NativeAction {
                        kind,
                        repository,
                        nevra,
                        old_nevra: None,
                        installed_instance: None,
                        installed_header_sha256: None,
                        requested_spec: requested_spec
                            .map(PackageSpec::parse)
                            .transpose()
                            .map_err(|_| {
                                PlanError::Invalid("native requested selector is invalid")
                            })?,
                        requested_relation,
                        provenance: None,
                        transaction_counterpart_nevra,
                    })
                },
            )
            .collect::<Result<Vec<_>, PlanError>>()?;
        let actions = pair_actions(raw, inventory)?;
        let decisions = result
            .decisions
            .into_iter()
            .map(|item| {
                let requiring_repo = identities
                    .get(&item.requiring)
                    .cloned()
                    .ok_or_else(|| PlanError::MissingParent(item.requiring.clone()))?;
                let provider_repo = if item.provider_installed {
                    "@System".into()
                } else {
                    identities
                        .get(&item.provider)
                        .cloned()
                        .ok_or_else(|| PlanError::Unresolved(item.provider.clone()))?
                };
                let package = metadata_index
                    .get(requiring_repo.as_str())
                    .and_then(|packages| packages.get(item.requiring.as_str()))
                    .copied()
                    .ok_or(PlanError::Invalid(
                        "native requiring identity absent from rpm-md",
                    ))?;
                let kind = if item.weak {
                    DependencyKind::Weak
                } else {
                    DependencyKind::Strong
                };
                let provider_package = (!item.provider_installed)
                    .then(|| {
                        metadata_index
                            .get(provider_repo.as_str())
                            .and_then(|packages| packages.get(item.provider.as_str()))
                            .copied()
                            .ok_or(PlanError::Invalid(
                                "native provider identity absent from rpm-md",
                            ))
                    })
                    .transpose()?;
                let requirement =
                    decision_requirement(package, provider_package, item.weak, &item.relation)?;
                Ok(NativeDecision {
                    requiring_nevra: item.requiring,
                    requiring_repo,
                    requirement,
                    kind,
                    provider_nevra: item.provider,
                    provider_repo,
                    provider_installed: item.provider_installed,
                })
            })
            .collect::<Result<Vec<_>, PlanError>>()?;
        let satisfied_specs = result
            .satisfied_specs
            .into_iter()
            .map(PackageSpec::parse)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| PlanError::Invalid("native satisfied selector is invalid"))?;
        Ok(Self {
            source_transcript_sha256,
            actions,
            decisions,
            satisfied_specs,
        })
    }

    pub fn satisfied_specs(&self) -> &[PackageSpec] {
        &self.satisfied_specs
    }

    pub fn into_resolved(
        self,
        requested: &[&str],
        candidates: &[CandidatePackage],
        metadata: &[(&str, &dnfast_metadata::CompletePackage)],
        inventory: &dnfast_core::InstalledInventory,
    ) -> Result<Vec<ResolvedAction>, PlanError> {
        let metadata = metadata
            .iter()
            .map(|(repository, package)| (*repository, PackageEvidenceRef::Complete(package)))
            .collect::<Vec<_>>();
        self.into_resolved_evidence(requested, candidates, &metadata, inventory)
    }

    pub fn into_resolved_compact(
        self,
        requested: &[&str],
        candidates: &[CandidatePackage],
        metadata: &[(&str, &crate::NativePackageEvidence)],
        inventory: &dnfast_core::InstalledInventory,
    ) -> Result<Vec<ResolvedAction>, PlanError> {
        let metadata = metadata
            .iter()
            .map(|(repository, package)| (*repository, PackageEvidenceRef::Compact(package)))
            .collect::<Vec<_>>();
        self.into_resolved_evidence(requested, candidates, &metadata, inventory)
    }

    fn into_resolved_evidence(
        self,
        requested: &[&str],
        candidates: &[CandidatePackage],
        metadata: &[(&str, PackageEvidenceRef<'_>)],
        inventory: &dnfast_core::InstalledInventory,
    ) -> Result<Vec<ResolvedAction>, PlanError> {
        if self.source_transcript_sha256.len() != 64
            || !self
                .source_transcript_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(PlanError::Invalid("invalid native transcript digest"));
        }
        let expected_specs = requested
            .iter()
            .map(|value| {
                PackageSpec::parse(*value)
                    .map(|item| item.as_str().to_owned())
                    .map_err(|_| PlanError::Invalid("requested selector is invalid"))
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
        if expected_specs.len() != requested.len() {
            return Err(PlanError::Invalid("requested selector is duplicated"));
        }
        let action_ids = self
            .actions
            .iter()
            .map(|item| (item.nevra.as_str(), item.repository.as_str()))
            .collect::<BTreeSet<_>>();
        if action_ids.len() != self.actions.len() {
            return Err(PlanError::DuplicateAction("native identity".into()));
        }
        let mut assigned_specs = BTreeSet::new();
        for action in &self.actions {
            if action.requested_relation && action.requested_spec.is_none() {
                return Err(PlanError::Invalid("native relation selector is missing"));
            }
            if let Some(spec) = &action.requested_spec {
                if !expected_specs.contains(spec.as_str()) {
                    return Err(PlanError::Invalid(
                        "native selector is not in requested intent",
                    ));
                }
                if !assigned_specs.insert(spec.as_str()) {
                    return Err(PlanError::Invalid(
                        "native selector provenance is duplicated",
                    ));
                }
            }
        }
        let mut satisfied_specs = BTreeSet::new();
        for spec in &self.satisfied_specs {
            if !expected_specs.contains(spec.as_str()) {
                return Err(PlanError::Invalid(
                    "native satisfied selector is not in requested intent",
                ));
            }
            if assigned_specs.contains(spec.as_str()) || !satisfied_specs.insert(spec.as_str()) {
                return Err(PlanError::Invalid(
                    "native selector provenance is duplicated",
                ));
            }
        }
        if assigned_specs.len() + satisfied_specs.len() != expected_specs.len() {
            return Err(PlanError::Invalid("native selector provenance is missing"));
        }
        self.validate_decisions(&action_ids, metadata, inventory)?;
        let mut candidate_index = HashMap::<&str, HashMap<String, _>>::new();
        for candidate in candidates {
            candidate_index
                .entry(candidate.repo_id.as_str())
                .or_default()
                .insert(full_nevra(candidate), candidate);
        }
        self.actions
            .into_iter()
            .map(|action| {
                let candidate = candidate_index
                    .get(action.repository.as_str())
                    .and_then(|packages| packages.get(action.nevra.as_str()))
                    .copied()
                    .cloned();
                let (operation, name, instance, header, vendor) =
                    action_identity(&action, candidate.as_ref(), inventory)?;
                let edges = self
                    .decisions
                    .iter()
                    .filter(|decision| {
                        !decision.provider_installed
                            && decision.provider_nevra == action.nevra
                            && decision.provider_repo == action.repository
                            && (decision.requiring_nevra != decision.provider_nevra
                                || decision.requiring_repo != decision.provider_repo)
                    })
                    .map(|decision| {
                        Ok(DependencyEdge {
                            parent: nevra_name(&decision.requiring_nevra)?,
                            kind: decision.kind,
                        })
                    })
                    .collect::<Result<Vec<_>, PlanError>>()?;
                let requested_spec = action.requested_spec;
                let requested = requested_spec.is_some()
                    || (expected_specs.is_empty()
                        && matches!(
                            operation,
                            ResolvedOperation::Upgrade
                                | ResolvedOperation::Downgrade
                                | ResolvedOperation::Reinstall
                        ));
                Ok(ResolvedAction {
                    operation,
                    requested,
                    requested_spec,
                    requested_relation: action.requested_relation,
                    name,
                    candidate,
                    installed_instance: instance,
                    installed_header_sha256: header,
                    installed_vendor: vendor,
                    dependency_edges: edges,
                    required_by_remaining: vec![],
                    unresolved_dependencies: vec![],
                    provenance: action.provenance,
                    introduced_by_requested: false,
                    solver_rule: "libsolv typed causal decision".into(),
                })
            })
            .collect()
    }

    fn validate_decisions(
        &self,
        actions: &BTreeSet<(&str, &str)>,
        metadata: &[(&str, PackageEvidenceRef<'_>)],
        inventory: &dnfast_core::InstalledInventory,
    ) -> Result<(), PlanError> {
        let mut metadata_index = HashMap::<&str, HashMap<String, _>>::new();
        for (repository, package) in metadata {
            metadata_index
                .entry(*repository)
                .or_default()
                .insert(package.nevra(), *package);
        }
        for decision in &self.decisions {
            if !actions.contains(&(
                decision.requiring_nevra.as_str(),
                decision.requiring_repo.as_str(),
            )) {
                return Err(PlanError::MissingParent(decision.requiring_nevra.clone()));
            }
            if !decision.provider_installed
                && !actions.contains(&(
                    decision.provider_nevra.as_str(),
                    decision.provider_repo.as_str(),
                ))
            {
                return Err(PlanError::Unresolved(decision.requiring_nevra.clone()));
            }
            if decision.provider_installed {
                if decision.provider_repo != "@System" {
                    return Err(PlanError::Invalid("installed provider repository differs"));
                }
                unique_installed(&decision.provider_nevra, inventory)?;
            } else if decision.provider_repo == "@System" {
                return Err(PlanError::Invalid("action provider marked as system"));
            }
            let requiring = metadata_index
                .get(decision.requiring_repo.as_str())
                .and_then(|packages| packages.get(decision.requiring_nevra.as_str()))
                .copied()
                .ok_or(PlanError::Invalid(
                    "native requiring identity absent from rpm-md",
                ))?;
            let provider = (!decision.provider_installed)
                .then(|| {
                    metadata_index
                        .get(decision.provider_repo.as_str())
                        .and_then(|packages| packages.get(decision.provider_nevra.as_str()))
                        .copied()
                        .ok_or(PlanError::Invalid(
                            "native provider identity absent from rpm-md",
                        ))
                })
                .transpose()?;
            let weak = decision.kind == DependencyKind::Weak;
            if decision_requirement(
                requiring,
                provider,
                weak,
                &relation_text(&decision.requirement),
            )? != decision.requirement
            {
                return Err(PlanError::Invalid(
                    "native decision relation differs from rpm-md",
                ));
            }
        }
        Ok(())
    }
}

fn decision_requirement(
    requiring: PackageEvidenceRef<'_>,
    provider: Option<PackageEvidenceRef<'_>>,
    weak: bool,
    relation: &str,
) -> Result<dnfast_metadata::Relation, PlanError> {
    let direct = if weak {
        requiring.recommends()
    } else {
        requiring.requires()
    };
    if let Some(found) = matching_relation(direct, relation)? {
        return Ok(found);
    }
    if weak {
        if let Some(provider) = provider {
            let supplement = matching_relation(provider.supplements(), relation)?;
            let enhance = matching_relation(provider.enhances(), relation)?;
            match (supplement, enhance) {
                (Some(found), None) | (None, Some(found)) => return Ok(found),
                (Some(_), Some(_)) => {
                    return Err(PlanError::Invalid(
                        "native reverse relation is ambiguous in rpm-md",
                    ));
                }
                (None, None) => {}
            }
        }
    }
    Err(PlanError::Invalid("native relation absent from rpm-md"))
}

fn matching_relation(
    evidence: RelationEvidenceRef<'_>,
    relation: &str,
) -> Result<Option<dnfast_metadata::Relation>, PlanError> {
    let mut found = None;
    match evidence {
        RelationEvidenceRef::Complete(items) => {
            for item in items.iter().filter(|item| relation_text(item) == relation) {
                if found.replace(item.clone()).is_some() {
                    return Err(PlanError::Invalid("native relation is ambiguous in rpm-md"));
                }
            }
        }
        RelationEvidenceRef::Compact(items) => {
            for item in items.iter().filter(|item| item.as_str() == relation) {
                if found.replace(parse_compact_relation(item)?).is_some() {
                    return Err(PlanError::Invalid("native relation is ambiguous in rpm-md"));
                }
            }
        }
    }
    Ok(found)
}

fn parse_compact_relation(value: &str) -> Result<dnfast_metadata::Relation, PlanError> {
    let operators = [
        (" <= ", dnfast_metadata::RelationFlags::LessEqual),
        (" >= ", dnfast_metadata::RelationFlags::GreaterEqual),
        (" = ", dnfast_metadata::RelationFlags::Equal),
        (" < ", dnfast_metadata::RelationFlags::Less),
        (" > ", dnfast_metadata::RelationFlags::Greater),
    ];
    let Some((name, evr, flags)) = operators.iter().find_map(|(separator, flags)| {
        value
            .split_once(separator)
            .map(|(name, evr)| (name, evr, *flags))
    }) else {
        return if value.is_empty() {
            Err(PlanError::Invalid("empty compact rpm-md relation"))
        } else {
            Ok(dnfast_metadata::Relation {
                name: value.into(),
                flags: None,
                epoch: None,
                version: None,
                release: None,
                pre: false,
            })
        };
    };
    if name.is_empty() {
        return Err(PlanError::Invalid("empty compact rpm-md relation name"));
    }
    let (epoch, version_release) = evr
        .split_once(':')
        .map_or((None, evr), |(epoch, rest)| (Some(epoch.into()), rest));
    let (version, release) = version_release
        .rsplit_once('-')
        .map_or((version_release, None), |(version, release)| {
            (version, Some(release.into()))
        });
    Ok(dnfast_metadata::Relation {
        name: name.into(),
        flags: Some(flags),
        epoch,
        version: Some(version.into()),
        release,
        pre: false,
    })
}

fn action_identity(
    action: &NativeAction,
    candidate: Option<&CandidatePackage>,
    inventory: &dnfast_core::InstalledInventory,
) -> Result<ResolvedIdentity, PlanError> {
    match action.kind.as_str() {
        "install" | "obsoletes" => {
            let value =
                candidate.ok_or(PlanError::Invalid("native install missing exact candidate"))?;
            Ok((
                ResolvedOperation::Install,
                value.name.clone(),
                None,
                None,
                None,
            ))
        }
        "upgrade" => {
            let value =
                candidate.ok_or(PlanError::Invalid("native upgrade missing exact candidate"))?;
            let old = exact_installed(action, inventory)?;
            Ok((
                ResolvedOperation::Upgrade,
                value.name.clone(),
                Some(old.db_instance()),
                Some(old.immutable_header_sha256().as_str().into()),
                Some(old.vendor().into()),
            ))
        }
        "downgrade" => {
            let value = candidate.ok_or(PlanError::Invalid(
                "native downgrade missing exact candidate",
            ))?;
            let old = exact_installed(action, inventory)?;
            Ok((
                ResolvedOperation::Downgrade,
                value.name.clone(),
                Some(old.db_instance()),
                Some(old.immutable_header_sha256().as_str().into()),
                Some(old.vendor().into()),
            ))
        }
        "reinstall" | "change" => {
            let value = candidate.ok_or(PlanError::Invalid(
                "native reinstall missing exact candidate",
            ))?;
            let old = exact_installed(action, inventory)?;
            Ok((
                ResolvedOperation::Reinstall,
                value.name.clone(),
                Some(old.db_instance()),
                Some(old.immutable_header_sha256().as_str().into()),
                Some(old.vendor().into()),
            ))
        }
        "erase" | "obsoleted" => {
            let old = exact_installed(action, inventory)?;
            Ok((
                ResolvedOperation::Remove,
                old.name().into(),
                Some(old.db_instance()),
                Some(old.immutable_header_sha256().as_str().into()),
                Some(old.vendor().into()),
            ))
        }
        _ => Err(PlanError::ConflictingAction(action.nevra.clone())),
    }
}

fn exact_installed<'a>(
    action: &NativeAction,
    inventory: &'a dnfast_core::InstalledInventory,
) -> Result<&'a dnfast_core::InstalledPackage, PlanError> {
    let nevra = action.old_nevra.as_deref().unwrap_or(&action.nevra);
    let instance = action
        .installed_instance
        .ok_or(PlanError::Invalid("native old action missing instance"))?;
    let header = action
        .installed_header_sha256
        .as_deref()
        .ok_or(PlanError::Invalid("native old action missing header"))?;
    inventory
        .erase_target(instance, header)
        .map_err(|_| PlanError::InstalledMissing(nevra.into()))
        .and_then(|item| {
            if installed_nevra(item) == nevra {
                Ok(item)
            } else {
                Err(PlanError::InstalledMissing(nevra.into()))
            }
        })
}

fn pair_actions(
    mut raw: Vec<NativeAction>,
    inventory: &dnfast_core::InstalledInventory,
) -> Result<Vec<NativeAction>, PlanError> {
    for action in raw.iter_mut().filter(|item| item.repository == "@System") {
        let installed = unique_installed(&action.nevra, inventory)?;
        action.old_nevra = Some(action.nevra.clone());
        action.installed_instance = Some(installed.db_instance());
        action.installed_header_sha256 = Some(installed.immutable_header_sha256().as_str().into());
    }
    let mut paired = BTreeSet::new();
    for index in 0..raw.len() {
        let old_kind = match raw[index].kind.as_str() {
            "upgrade" => Some("upgraded"),
            "downgrade" => Some("downgraded"),
            "reinstall" => Some("reinstalled"),
            "change" => Some("changed"),
            "obsoletes" => Some("obsoleted"),
            _ => None,
        };
        let Some(old_kind) = old_kind else { continue };
        let name = nevra_name(&raw[index].nevra)?;
        let new_nevra = raw[index].nevra.clone();
        let matches = raw
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                item.kind == old_kind
                    && item.repository == "@System"
                    && (item.transaction_counterpart_nevra.as_deref() == Some(new_nevra.as_str())
                        || raw[index].transaction_counterpart_nevra.as_deref()
                            == Some(item.nevra.as_str()))
            })
            .filter(|(_, item)| {
                old_kind == "obsoleted" || nevra_name(&item.nevra).as_deref() == Ok(name.as_str())
            })
            .map(|(position, _)| position)
            .collect::<Vec<_>>();
        if matches.is_empty() {
            return Err(PlanError::InstalledMissing(name));
        }
        if matches!(
            old_kind,
            "upgraded" | "downgraded" | "reinstalled" | "changed"
        ) && matches.len() != 1
        {
            return Err(PlanError::AmbiguousInstalled(name));
        }
        let parent = format!("{}:{}", raw[index].repository, raw[index].nevra);
        for old in matches {
            if !paired.insert(old) {
                return Err(PlanError::AmbiguousInstalled(raw[old].nevra.clone()));
            }
            if old_kind == "obsoleted" {
                raw[old].kind = "erase".into();
                raw[old].provenance = Some(crate::ActionProvenance::ObsoletedBy {
                    parent_action_identity: parent.clone(),
                });
            } else {
                let old_nevra = raw[old].nevra.clone();
                let instance = raw[old].installed_instance;
                let header = raw[old].installed_header_sha256.clone();
                raw[index].old_nevra = Some(old_nevra);
                raw[index].installed_instance = instance;
                raw[index].installed_header_sha256 = header;
            }
        }
    }
    // libsolv may classify a new package as an upgrade of its same-name old
    // package while that one new package also obsoletes additional installed
    // packages.  transaction_obs_pkg on each old-side step retains the exact
    // new counterpart even though the active step is not itself classified as
    // SOLVER_TRANSACTION_OBSOLETES.  Preserve every such removal explicitly.
    for old in 0..raw.len() {
        if raw[old].kind != "obsoleted" || paired.contains(&old) {
            continue;
        }
        let counterpart = raw[old]
            .transaction_counterpart_nevra
            .as_deref()
            .ok_or_else(|| PlanError::UnpairedNativeOld(raw[old].nevra.clone()))?;
        let matches = raw
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                item.repository != "@System"
                    && item.nevra == counterpart
                    && matches!(
                        item.kind.as_str(),
                        "install" | "upgrade" | "downgrade" | "reinstall" | "change" | "obsoletes"
                    )
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        let [active] = matches.as_slice() else {
            return Err(PlanError::UnpairedNativeOld(format!(
                "identity={} counterpart={} active_matches={}",
                raw[old].nevra,
                counterpart,
                matches.len()
            )));
        };
        let parent = format!("{}:{}", raw[*active].repository, raw[*active].nevra);
        paired.insert(old);
        raw[old].kind = "erase".into();
        raw[old].provenance = Some(crate::ActionProvenance::ObsoletedBy {
            parent_action_identity: parent,
        });
    }
    if let Some((_, item)) = raw.iter().enumerate().find(|(index, item)| {
        matches!(
            item.kind.as_str(),
            "upgraded" | "downgraded" | "reinstalled" | "changed" | "obsoleted"
        ) && !paired.contains(index)
    }) {
        return Err(PlanError::UnpairedNativeOld(format!(
            "kind={} identity={} counterpart={}",
            item.kind,
            item.nevra,
            item.transaction_counterpart_nevra
                .as_deref()
                .unwrap_or("none")
        )));
    }
    Ok(raw
        .into_iter()
        .filter(|item| {
            !matches!(
                item.kind.as_str(),
                "upgraded" | "downgraded" | "reinstalled" | "changed"
            )
        })
        .collect())
}

fn unique_installed<'a>(
    nevra: &str,
    inventory: &'a dnfast_core::InstalledInventory,
) -> Result<&'a dnfast_core::InstalledPackage, PlanError> {
    let matches = inventory
        .packages()
        .iter()
        .filter(|item| installed_nevra(item) == nevra)
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [] => Err(PlanError::InstalledMissing(nevra.into())),
        [item] => Ok(*item),
        _ => Err(PlanError::AmbiguousInstalled(nevra.into())),
    }
}

fn full_nevra(item: &CandidatePackage) -> String {
    format!(
        "{}-{}:{}-{}.{}",
        item.name,
        item.evra.epoch(),
        item.evra.version(),
        item.evra.release(),
        arch(item.evra.arch())
    )
}
fn installed_nevra(item: &dnfast_core::InstalledPackage) -> String {
    format!(
        "{}-{}:{}-{}.{}",
        item.name(),
        item.evra().epoch(),
        item.evra().version(),
        item.evra().release(),
        arch(item.evra().arch())
    )
}
fn complete_nevra(item: &dnfast_metadata::CompletePackage) -> String {
    format!(
        "{}-{}:{}-{}.{}",
        item.name, item.epoch, item.version, item.release, item.arch
    )
}
fn relation_text(item: &dnfast_metadata::Relation) -> String {
    let Some(flags) = item.flags else {
        return item.name.clone();
    };
    let operator = match flags {
        dnfast_metadata::RelationFlags::Equal => "=",
        dnfast_metadata::RelationFlags::Less => "<",
        dnfast_metadata::RelationFlags::LessEqual => "<=",
        dnfast_metadata::RelationFlags::Greater => ">",
        dnfast_metadata::RelationFlags::GreaterEqual => ">=",
    };
    let epoch = item
        .epoch
        .as_deref()
        .filter(|value| *value != "0")
        .map(|value| format!("{value}:"))
        .unwrap_or_default();
    let release = item
        .release
        .as_deref()
        .map(|value| format!("-{value}"))
        .unwrap_or_default();
    format!(
        "{} {operator} {epoch}{}{release}",
        item.name,
        item.version.as_deref().unwrap_or_default()
    )
}
fn arch(value: dnfast_core::Architecture) -> &'static str {
    value.as_rpm_arch()
}
fn nevra_name(value: &str) -> Result<String, PlanError> {
    value
        .rsplit_once('-')
        .and_then(|(left, _)| left.rsplit_once('-').map(|(name, _)| name.to_owned()))
        .ok_or(PlanError::Invalid("invalid native full NEVRA"))
}

#[cfg(test)]
mod tests {
    use super::{NativeAction, arch, pair_actions, parse_compact_relation, relation_text};

    #[test]
    fn x86_64_native_solver_architecture_is_not_aarch64() {
        assert_eq!(arch(dnfast_core::Architecture::X86_64), "x86_64");
    }

    #[test]
    fn compact_rpm_md_relations_round_trip_native_text() {
        for value in [
            "libc.so.6()(64bit)",
            "rpmlib(CompressedFileNames) <= 3.0.4-1",
            "example = 2:1.4.0-3.fc44",
            "feature(foo) >= 9",
        ] {
            let parsed = parse_compact_relation(value).expect("valid compact relation");
            assert_eq!(relation_text(&parsed), value);
        }
        assert!(parse_compact_relation("").is_err());
        assert!(parse_compact_relation(" = 1").is_err());
    }

    #[test]
    fn downgrade_and_reinstall_pairs_retain_exact_installed_identity() {
        let inventory = dnfast_core::InstalledInventory::new(
            "sqlite",
            "6",
            vec![
                dnfast_core::InstalledPackage::new(
                    "demo",
                    dnfast_core::Evra::new(0, "2", "1", dnfast_core::Architecture::X86_64),
                    "Fedora",
                    7,
                    1,
                    "a".repeat(64),
                )
                .unwrap(),
            ],
        )
        .unwrap();
        for (active, passive, target) in [
            ("downgrade", "downgraded", "demo-0:1-1.x86_64"),
            ("reinstall", "reinstalled", "demo-0:2-1.x86_64"),
        ] {
            let old = "demo-0:2-1.x86_64";
            let paired = pair_actions(
                vec![
                    NativeAction {
                        kind: active.into(),
                        repository: "fedora".into(),
                        nevra: target.into(),
                        old_nevra: None,
                        installed_instance: None,
                        installed_header_sha256: None,
                        requested_spec: Some(dnfast_core::PackageSpec::parse("demo").unwrap()),
                        requested_relation: false,
                        provenance: None,
                        transaction_counterpart_nevra: Some(old.into()),
                    },
                    NativeAction {
                        kind: passive.into(),
                        repository: "@System".into(),
                        nevra: old.into(),
                        old_nevra: None,
                        installed_instance: None,
                        installed_header_sha256: None,
                        requested_spec: None,
                        requested_relation: false,
                        provenance: None,
                        transaction_counterpart_nevra: Some(target.into()),
                    },
                ],
                &inventory,
            )
            .unwrap();
            assert_eq!(paired.len(), 1);
            assert_eq!(paired[0].installed_instance, Some(7));
            assert_eq!(paired[0].installed_header_sha256, Some("a".repeat(64)));
            assert_eq!(paired[0].old_nevra.as_deref(), Some(old));
        }
    }

    #[test]
    fn upgrade_pairs_additional_old_side_obsoletes_to_the_exact_new_action() {
        let package = |name: &str, instance: u64, digest: char| {
            dnfast_core::InstalledPackage::new(
                name,
                dnfast_core::Evra::new(0, "1", "1", dnfast_core::Architecture::X86_64),
                "Fedora",
                instance,
                1,
                digest.to_string().repeat(64),
            )
            .unwrap()
        };
        let inventory = dnfast_core::InstalledInventory::new(
            "sqlite",
            "6",
            vec![package("demo", 7, 'a'), package("demo-plugin", 8, 'b')],
        )
        .unwrap();
        let action = |kind: &str, repository: &str, nevra: &str, counterpart: &str| NativeAction {
            kind: kind.into(),
            repository: repository.into(),
            nevra: nevra.into(),
            old_nevra: None,
            installed_instance: None,
            installed_header_sha256: None,
            requested_spec: None,
            requested_relation: false,
            provenance: None,
            transaction_counterpart_nevra: Some(counterpart.into()),
        };
        let target = "demo-0:2-1.x86_64";
        let old = "demo-0:1-1.x86_64";
        let plugin = "demo-plugin-0:1-1.x86_64";
        let paired = pair_actions(
            vec![
                action("upgrade", "fedora", target, old),
                action("upgraded", "@System", old, target),
                action("obsoleted", "@System", plugin, target),
            ],
            &inventory,
        )
        .unwrap();
        assert_eq!(paired.len(), 2);
        assert_eq!(paired[0].kind, "upgrade");
        assert_eq!(paired[0].old_nevra.as_deref(), Some(old));
        assert_eq!(paired[1].kind, "erase");
        assert_eq!(paired[1].installed_instance, Some(8));
        assert_eq!(
            paired[1].provenance,
            Some(crate::ActionProvenance::ObsoletedBy {
                parent_action_identity: format!("fedora:{target}")
            })
        );
    }
}

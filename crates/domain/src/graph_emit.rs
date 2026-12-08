//! Converts subdomain, DNS, TLS, and RDAP reports into domain-agnostic `graph::FactBatch` payloads.

use std::collections::BTreeMap;

use graph::{
    Confidence, EdgeInput, EntityId, EntityInput, EntityKind, EvidenceInput, FactBatch, Relation,
};
use schema::{
    artifact_id, asn_id, cert_id, cidr_id, domain_id, kinds, normalize_domain, org_id, parse_ip_id,
    relations, strip_wildcard_prefix, tech_id, vault_source, website_id,
};

use crate::dns::DnsReport;
use crate::error::Result;
use crate::rdap::RdapReport;
use crate::subdomains::SubdomainCandidate;
use crate::tls::TlsReport;
use crate::web::WebProbeReport;

/// Converts subdomain candidates into `Domain` nodes and `subdomain_of` edges.
///
/// # Errors
///
/// Returns [`crate::DomainError::Graph`] if any generated id/kind/relation fails validation.
pub fn emit_subdomains(apex: &str, candidates: &[SubdomainCandidate]) -> Result<FactBatch> {
    let mut batch = FactBatch::default();
    let Some(apex_norm) = normalize_domain(apex) else {
        return Ok(batch);
    };
    let Some(apex_id) = domain_id(&apex_norm) else {
        return Ok(batch);
    };
    push_entity(
        &mut batch,
        &apex_id,
        kinds::DOMAIN,
        &apex_norm,
        BTreeMap::new(),
    )?;

    for cand in candidates {
        let Some(sub_id) = domain_id(&cand.domain) else {
            continue;
        };
        push_entity(
            &mut batch,
            &sub_id,
            kinds::DOMAIN,
            &cand.domain,
            BTreeMap::new(),
        )?;
        if cand.domain != apex_norm {
            let evidence = cand
                .sources
                .iter()
                .map(|src| EvidenceInput {
                    source: format!("subdomain://{src}"),
                    analyzer: src.clone(),
                    confidence: Confidence::Medium,
                    detail: format!("discovered {} under {apex_norm}", cand.domain),
                    attributes: BTreeMap::from([("apex".into(), apex_norm.clone())]),
                })
                .collect();
            push_edge(
                &mut batch,
                &sub_id,
                relations::SUBDOMAIN_OF,
                &apex_id,
                evidence,
            )?;
        }
    }
    Ok(batch)
}

/// Converts a [`DnsReport`] into `domain`, `ip`, and `tech` (TXT `SaaS` signal) facts.
///
/// # Errors
///
/// Returns [`crate::DomainError::Graph`] if any generated id/kind/relation fails validation.
pub fn emit_dns(report: &DnsReport) -> Result<FactBatch> {
    let mut batch = FactBatch::default();
    let Some(dom_id) = domain_id(&report.domain) else {
        return Ok(batch);
    };
    let mut dom_props = BTreeMap::new();
    if report.dangling_cname {
        dom_props.insert("dangling_cname".into(), "true".into());
    }
    push_entity(
        &mut batch,
        &dom_id,
        kinds::DOMAIN,
        &report.domain,
        dom_props,
    )?;

    let src = format!("dns://{}", report.domain);
    for raw_ip in report.a.iter().chain(&report.aaaa) {
        if let Some(ip_ent_id) = parse_ip_id(raw_ip) {
            push_entity(&mut batch, &ip_ent_id, kinds::IP, raw_ip, BTreeMap::new())?;
            push_edge(
                &mut batch,
                &dom_id,
                relations::RESOLVES_TO,
                &ip_ent_id,
                vec![ev(
                    &src,
                    "dns",
                    Confidence::High,
                    format!("{} -> {raw_ip}", report.domain),
                )],
            )?;
        }
    }

    emit_dns_name_edges(
        &mut batch,
        &dom_id,
        &src,
        &report.cname,
        relations::CNAME_TO,
    )?;
    emit_dns_name_edges_rev(
        &mut batch,
        &dom_id,
        &src,
        &report.ns,
        relations::NAMESERVER_FOR,
    )?;
    let mx_hosts: Vec<String> = report.mx.iter().map(|m| m.exchange.clone()).collect();
    emit_dns_name_edges_rev(
        &mut batch,
        &dom_id,
        &src,
        &mx_hosts,
        relations::MAIL_SERVER_FOR,
    )?;

    for sig in &report.txt_signals {
        if let Some(tid) = tech_id(&format!("dns.{}", sig.provider)) {
            push_entity(
                &mut batch,
                &tid,
                kinds::TECH,
                &sig.provider,
                BTreeMap::from([("signal_kind".into(), sig.kind.clone())]),
            )?;
            push_edge(
                &mut batch,
                &dom_id,
                relations::USES,
                &tid,
                vec![ev(&src, "dns-txt", Confidence::High, sig.raw.clone())],
            )?;
        }
    }
    Ok(batch)
}

/// Converts a [`TlsReport`] into `tls_cert`, `org`, `domain`, and `presents_cert`/`issued_for`/`issued_by` facts.
///
/// # Errors
///
/// Returns [`crate::DomainError::Graph`] if any generated id/kind/relation fails validation.
pub fn emit_tls(report: &TlsReport) -> Result<FactBatch> {
    let mut batch = FactBatch::default();
    let Some(dom_id) = domain_id(&report.host) else {
        return Ok(batch);
    };
    let Some(leaf) = report.chain.first() else {
        return Ok(batch);
    };
    let Some(leaf_id) = cert_id(&leaf.sha256) else {
        return Ok(batch);
    };

    let mut cert_props = BTreeMap::from([
        ("verified".into(), report.verified.to_string()),
        ("not_before".into(), leaf.not_before.clone()),
        ("not_after".into(), leaf.not_after.clone()),
    ]);
    if let Some(cn) = &leaf.subject_cn {
        cert_props.insert("subject_cn".into(), cn.clone());
    }
    let label = leaf.subject_cn.as_deref().unwrap_or(&leaf.sha256);
    push_entity(&mut batch, &leaf_id, kinds::TLS_CERT, label, cert_props)?;

    let src = format!("tls://{}:{}", report.host, report.port);
    push_edge(
        &mut batch,
        &dom_id,
        relations::PRESENTS_CERT,
        &leaf_id,
        vec![ev(
            &src,
            "tls",
            Confidence::High,
            format!("{}@{}", report.host, report.ip),
        )],
    )?;

    for san in &leaf.sans {
        let clean = strip_wildcard_prefix(san);
        if let Some(san_id) = domain_id(clean) {
            push_entity(&mut batch, &san_id, kinds::DOMAIN, clean, BTreeMap::new())?;
            push_edge(
                &mut batch,
                &leaf_id,
                relations::ISSUED_FOR,
                &san_id,
                vec![ev(&src, "tls-san", Confidence::High, san.clone())],
            )?;
        }
    }

    if let Some(issuer_name) = leaf.issuer_org.as_deref().or(leaf.issuer_cn.as_deref())
        && let Some(issuer_id) = org_id(issuer_name)
    {
        push_entity(
            &mut batch,
            &issuer_id,
            kinds::ORG,
            issuer_name,
            BTreeMap::new(),
        )?;
        push_edge(
            &mut batch,
            &leaf_id,
            relations::ISSUED_BY,
            &issuer_id,
            vec![ev(
                &src,
                "tls-issuer",
                Confidence::High,
                issuer_name.to_owned(),
            )],
        )?;
    }
    Ok(batch)
}

/// Converts a [`RdapReport`] into `domain`/`ip`, `cidr`, `asn`, and `org` facts.
///
/// # Errors
///
/// Returns [`crate::DomainError::Graph`] if any generated id/kind/relation fails validation.
pub fn emit_rdap(report: &RdapReport) -> Result<FactBatch> {
    let mut batch = FactBatch::default();
    let src = format!("rdap://{}", report.query);

    if let Some(ip_ent_id) = parse_ip_id(&report.query) {
        push_entity(
            &mut batch,
            &ip_ent_id,
            kinds::IP,
            &report.query,
            BTreeMap::new(),
        )?;
        if let Some(cidr) = &report.cidr
            && let Some(cid) = cidr_id(cidr)
        {
            push_entity(&mut batch, &cid, kinds::CIDR, cidr, BTreeMap::new())?;
            push_edge(
                &mut batch,
                &ip_ent_id,
                relations::IN_RANGE,
                &cid,
                vec![ev(&src, "rdap", Confidence::High, cidr.clone())],
            )?;
            if let Some(asn) = report.asn {
                let aid = asn_id(asn);
                push_entity(
                    &mut batch,
                    &aid,
                    kinds::ASN,
                    &format!("AS{asn}"),
                    BTreeMap::new(),
                )?;
                push_edge(
                    &mut batch,
                    &cid,
                    relations::ANNOUNCED_BY,
                    &aid,
                    vec![ev(&src, "rdap", Confidence::High, format!("AS{asn}"))],
                )?;
            }
        }
        if let Some(org_name) = &report.organization
            && let Some(oid) = org_id(org_name)
        {
            push_entity(&mut batch, &oid, kinds::ORG, org_name, BTreeMap::new())?;
            push_edge(
                &mut batch,
                &ip_ent_id,
                relations::OWNED_BY,
                &oid,
                vec![ev(&src, "rdap", Confidence::Medium, org_name.clone())],
            )?;
        }
        return Ok(batch);
    }

    if let Some(dom_id) = domain_id(&report.query) {
        push_entity(
            &mut batch,
            &dom_id,
            kinds::DOMAIN,
            &report.query,
            BTreeMap::new(),
        )?;
        if let Some(reg) = &report.registrar
            && let Some(rid) = org_id(reg)
        {
            push_entity(&mut batch, &rid, kinds::ORG, reg, BTreeMap::new())?;
            push_edge(
                &mut batch,
                &dom_id,
                relations::REGISTERED_WITH,
                &rid,
                vec![ev(&src, "rdap", Confidence::High, reg.clone())],
            )?;
        }
        if let Some(org_name) = &report.organization
            && let Some(oid) = org_id(org_name)
        {
            push_entity(&mut batch, &oid, kinds::ORG, org_name, BTreeMap::new())?;
            push_edge(
                &mut batch,
                &dom_id,
                relations::OWNED_BY,
                &oid,
                vec![ev(&src, "rdap", Confidence::Medium, org_name.clone())],
            )?;
        }
    }
    Ok(batch)
}

/// Emits graph entities and edges for one probed web origin and any harvested Vault scripts.
///
/// # Errors
///
/// Returns an error if any graph `EntityId`, `EntityKind`, or `Relation` fails validation.
pub fn emit_web_probe(report: &WebProbeReport) -> Result<FactBatch> {
    let mut batch = FactBatch::default();
    let Some(site_id) = website_id(&report.final_url).or_else(|| website_id(&report.url)) else {
        return Ok(batch);
    };

    let mut props = BTreeMap::from([
        ("status".to_owned(), report.status.to_string()),
        ("host".to_owned(), report.host.clone()),
        ("ip".to_owned(), report.ip.clone()),
    ]);
    if let Some(title) = &report.title {
        props.insert("title".to_owned(), title.clone());
    }
    if let Some(server) = &report.server {
        props.insert("server".to_owned(), server.clone());
    }
    if let Some(ct) = &report.content_type {
        props.insert("content_type".to_owned(), ct.clone());
    }
    let label = report
        .title
        .as_deref()
        .filter(|t| !t.is_empty())
        .unwrap_or(&report.final_url);
    push_entity(&mut batch, &site_id, kinds::WEBSITE, label, props)?;

    let src = report.final_url.as_str();
    if let Some(dom_id) = domain_id(&report.host) {
        push_entity(
            &mut batch,
            &dom_id,
            kinds::DOMAIN,
            &report.host,
            BTreeMap::new(),
        )?;
        push_edge(
            &mut batch,
            &site_id,
            relations::HOSTED_ON,
            &dom_id,
            vec![ev(
                src,
                "web_probe",
                Confidence::High,
                report.final_url.clone(),
            )],
        )?;
    }
    if let Some(ip_ent) = parse_ip_id(&report.ip) {
        push_entity(&mut batch, &ip_ent, kinds::IP, &report.ip, BTreeMap::new())?;
        push_edge(
            &mut batch,
            &site_id,
            relations::HOSTED_ON,
            &ip_ent,
            vec![ev(src, "web_probe", Confidence::High, report.ip.clone())],
        )?;
    }

    emit_web_extras(&mut batch, &site_id, src, report)?;
    Ok(batch)
}

fn emit_web_extras(
    batch: &mut FactBatch,
    site_id: &str,
    src: &str,
    report: &WebProbeReport,
) -> Result<()> {
    for hop in report.redirect_chain.windows(2) {
        if let (Some(from_site), Some(to_site)) = (website_id(&hop[0]), website_id(&hop[1]))
            && from_site != to_site
        {
            push_entity(batch, &from_site, kinds::WEBSITE, &hop[0], BTreeMap::new())?;
            push_entity(batch, &to_site, kinds::WEBSITE, &hop[1], BTreeMap::new())?;
            push_edge(
                batch,
                &from_site,
                relations::REDIRECTS_TO,
                &to_site,
                vec![ev(&hop[0], "web_probe", Confidence::High, hop[1].clone())],
            )?;
        }
    }

    if let Some(cp) = &report.bot_checkpoint
        && let Some(waf_id) = tech_id(&format!("waf.{}", cp.vendor))
    {
        let waf_props = BTreeMap::from([("category".to_owned(), "waf".to_owned())]);
        push_entity(batch, &waf_id, kinds::TECH, &cp.vendor, waf_props)?;
        push_edge(
            batch,
            site_id,
            relations::USES,
            &waf_id,
            vec![ev(
                src,
                "bot_checkpoint",
                Confidence::High,
                cp.reason.clone(),
            )],
        )?;
    }

    for asset in &report.harvested {
        let Some(art_id) = artifact_id(&asset.digest) else {
            continue;
        };
        let mut ap = BTreeMap::from([
            ("url".to_owned(), asset.url.clone()),
            ("vault_path".to_owned(), asset.vault_path.clone()),
            ("size".to_owned(), asset.size.to_string()),
            ("inline".to_owned(), asset.inline.to_string()),
        ]);
        if let Some(sm) = &asset.source_map_url {
            ap.insert("source_map_url".to_owned(), sm.clone());
        }
        push_entity(batch, &art_id, kinds::ARTIFACT, &asset.vault_path, ap)?;
        let art_src = match (&report.vault_sandbox, report.vault_snapshot) {
            (Some(sb), Some(snap)) => vault_source(sb, snap, &asset.vault_path),
            _ => src.to_owned(),
        };
        push_edge(
            batch,
            site_id,
            relations::SERVES,
            &art_id,
            vec![ev(
                &art_src,
                "web_harvest",
                Confidence::High,
                asset.url.clone(),
            )],
        )?;
    }
    Ok(())
}

fn emit_dns_name_edges(
    batch: &mut FactBatch,
    from_id: &str,
    src: &str,
    targets: &[String],
    rel: &str,
) -> Result<()> {
    for target in targets {
        if let Some(target_id) = domain_id(target) {
            push_entity(batch, &target_id, kinds::DOMAIN, target, BTreeMap::new())?;
            push_edge(
                batch,
                from_id,
                rel,
                &target_id,
                vec![ev(src, "dns", Confidence::High, target.clone())],
            )?;
        }
    }
    Ok(())
}

fn emit_dns_name_edges_rev(
    batch: &mut FactBatch,
    domain_ent_id: &str,
    src: &str,
    hosts: &[String],
    rel: &str,
) -> Result<()> {
    for host in hosts {
        if let Some(host_id) = domain_id(host) {
            push_entity(batch, &host_id, kinds::DOMAIN, host, BTreeMap::new())?;
            push_edge(
                batch,
                &host_id,
                rel,
                domain_ent_id,
                vec![ev(src, "dns", Confidence::High, host.clone())],
            )?;
        }
    }
    Ok(())
}

fn push_entity(
    batch: &mut FactBatch,
    id: &str,
    kind: &str,
    label: &str,
    properties: BTreeMap<String, String>,
) -> Result<()> {
    batch.entities.push(EntityInput {
        id: EntityId::new(id)?,
        kind: EntityKind::new(kind)?,
        label: label.to_owned(),
        properties,
    });
    Ok(())
}

fn push_edge(
    batch: &mut FactBatch,
    from: &str,
    relation: &str,
    to: &str,
    evidence: Vec<EvidenceInput>,
) -> Result<()> {
    batch.edges.push(EdgeInput {
        from: EntityId::new(from)?,
        relation: Relation::new(relation)?,
        to: EntityId::new(to)?,
        properties: BTreeMap::new(),
        evidence,
    });
    Ok(())
}

fn ev(source: &str, analyzer: &str, confidence: Confidence, detail: String) -> EvidenceInput {
    EvidenceInput {
        source: source.to_owned(),
        analyzer: analyzer.to_owned(),
        confidence,
        detail,
        attributes: BTreeMap::new(),
    }
}

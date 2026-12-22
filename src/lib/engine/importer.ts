/**
 * Turns uploaded IAM policies and Terraform into assets. Mirrors `/backend/import_assets.py`.
 *
 * Rule: only what is in the file becomes an asset, permission or trust. Anything
 * that can't be read becomes a warning, never a guess.
 */

import type { CloudAsset, NodeType } from "@/types/cloudpath";
import { Body, Evaluator, HclError, Value, isUnresolved, parseHcl, unresolved } from "./terraform-hcl";

type Obj = Record<string, unknown>;

export interface ImportedEnvironment {
  organization: string;
  accountId: string;
  region: string;
  sourceType: string;
  assets: CloudAsset[];
  warnings: string[];
  unsupportedResources: string[];
}

/** Stand-in account: uploads don't say which AWS account they belong to. */
export const ACCOUNT_ID = "492018472910";
const REGION = "us-east-1";
const ANY_PRINCIPAL_ID = "external:any-aws-principal";
const ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess";
const SENSITIVE_NAME = /vault|secret|pci|pii|prod|card|fin|confidential/i;

const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : v === undefined || v === null ? [] : [v]);
const objs = (v: unknown): Obj[] => list(v).filter(isObj);
const text = (v: unknown): string | null => (typeof v === "string" && v && !isUnresolved(v) ? v : null);

/** Data stores are ranked by name, because the file has no better signal. */
export const dataSensitivity = (name: string, type: NodeType): string =>
  SENSITIVE_NAME.test(name) ? "critical" : type === "SensitiveResource" ? "high" : "medium";

/** "123456789012" and its root ARN are the same principal. */
export const principalArn = (p: string): string => (/^\d{12}$/.test(p) ? `arn:aws:iam::${p}:root` : p);

function makeAsset(
  id: string,
  name: string,
  type: NodeType,
  service: string,
  extra: Partial<CloudAsset> = {}
): CloudAsset {
  return {
    id, name, type, service,
    provider: "aws", account_id: ACCOUNT_ID, region: REGION,
    is_public: false, sensitivity: "medium",
    permissions: [], explicit_denies: [], attached_policies: [], inline_policies: [], groups: [],
    network_config: {}, tags: {}, raw_evidence: {},
    risk_score: 0, risk_level: "Informational", relationships_summary: [],
    ...extra,
  };
}

/** Checks a policy document and returns it with `Statement` as a list, or null plus a warning. */
export function readPolicy(raw: unknown, where: string, warnings: string[]): Obj | null {
  const unreadable = () => {
    warnings.push(`The policy on ${where} could not be read from this file, so its permissions were not analysed.`);
    return null;
  };
  let doc = raw;
  if (typeof doc === "string") {
    try {
      doc = JSON.parse(doc);
    } catch {
      return unreadable();
    }
  }
  if (!isObj(doc)) return unreadable();
  const statements = list(doc.Statement);
  if (statements.length === 0 || !statements.every(isObj)) return unreadable();
  let unknownResource = false;
  let inverted = false;
  for (const s of statements as Obj[]) {
    const principals = isObj(s.Principal) ? Object.values(s.Principal).flatMap(list) : list(s.Principal);
    if (s.Effect !== "Allow" && s.Effect !== "Deny") return unreadable();
    if ([...list(s.Action), ...list(s.NotAction), ...principals].some((v) => typeof v !== "string" || isUnresolved(v))) {
      return unreadable();
    }
    if (s.Action === undefined && s.NotAction === undefined) return unreadable();
    if (list(s.Resource).some(isUnresolved)) unknownResource = true;
    if (s.NotAction !== undefined || s.NotResource !== undefined || s.NotPrincipal !== undefined) inverted = true;
  }
  if (unknownResource) {
    warnings.push(`The policy on ${where} points at resources that aren't in this file, so access to them was not checked.`);
  }
  if (inverted) {
    warnings.push(`The policy on ${where} uses NotAction, NotResource or NotPrincipal, which CloudPath doesn't fully evaluate. Review it by hand.`);
  }
  return { ...doc, Statement: statements };
}

/** Adds an asset for each outside principal that a role's trust policy names. */
function addExternalPrincipals(assets: CloudAsset[], warnings: string[]) {
  let sawAccount = false;
  for (const role of assets.filter((a) => a.type === "IAMRole")) {
    for (const s of objs(role.trust_policy?.Statement)) {
      if (s.Effect !== "Allow") continue;
      const aws = isObj(s.Principal) ? list(s.Principal.AWS) : list(s.Principal);
      for (const p of aws.map((v) => principalArn(String(v)))) {
        const any = p === "*";
        const id = any ? ANY_PRINCIPAL_ID : p;
        if ((!any && p.includes(ACCOUNT_ID)) || assets.some((a) => a.id === id)) continue;
        if (!any) sawAccount = true;
        assets.push(
          makeAsset(id, any ? "Any AWS principal (*)" : p, "ExternalPrincipal", "sts", {
            is_public: any,
            account_id: any ? "*" : (p.split(":")[4] ?? ""),
          })
        );
      }
    }
  }
  if (sawAccount) {
    warnings.push("This file doesn't say which AWS account it belongs to, so every account ID written in a trust policy is treated as external.");
  }
}

export function importStandalonePolicy(obj: Obj, formatHint?: string): ImportedEnvironment {
  const statements = objs(obj.Statement);
  const isTrust =
    formatHint === "iam_trust_policy_json" ||
    (statements.some((s) => s.Principal !== undefined) && statements.every((s) => s.Resource === undefined));
  const warnings: string[] = [];
  const doc = readPolicy(obj, "this upload", warnings);
  if (!doc) {
    throw new Error("This IAM policy can't be read. Each statement needs an Effect (Allow or Deny) and an Action.");
  }
  if (isTrust && !statements.some((s) => s.Principal !== undefined)) {
    throw new Error("This isn't a trust policy: no statement has a Principal. Import it as an IAM policy instead.");
  }
  const name = text(obj.PolicyName);
  const assets = isTrust
    ? [makeAsset(`arn:aws:iam::${ACCOUNT_ID}:role/UploadedTrustPolicy`, "UploadedTrustPolicy", "IAMRole", "iam", { trust_policy: doc, raw_evidence: obj })]
    : [makeAsset(`arn:aws:iam::${ACCOUNT_ID}:policy/UploadedIAMPolicy`, name ?? "UploadedIAMPolicy", "IAMPolicy", "iam", { document: doc, raw_evidence: obj })];
  addExternalPrincipals(assets, warnings);
  warnings.push(
    isTrust
      ? "A trust policy only says who can use a role, not what the role can do, so no attack paths can be shown. Upload Terraform to see them."
      : "A single policy doesn't say who has it or what data exists, so no attack paths can be shown. Upload Terraform to see them."
  );
  return {
    organization: isTrust ? "Standalone Trust Policy Analysis" : "Standalone Policy Analysis",
    accountId: ACCOUNT_ID,
    region: REGION,
    sourceType: isTrust ? "iam_trust_policy_json" : "iam_policy_json",
    assets,
    warnings,
    unsupportedResources: [],
  };
}

// ---------------------------------------------------------------- Terraform

interface TfResource {
  type: string;
  label: string;
  values: Obj;
  snippet?: string;
}

interface Identity {
  id: string;
  name: string;
}

const ASSET_TYPES: Record<string, { type: NodeType; service: string; arn: (name: string, path: string) => string }> = {
  aws_iam_user: { type: "IAMUser", service: "iam", arn: (n, p) => `arn:aws:iam::${ACCOUNT_ID}:user${p}${n}` },
  aws_iam_role: { type: "IAMRole", service: "iam", arn: (n, p) => `arn:aws:iam::${ACCOUNT_ID}:role${p}${n}` },
  aws_iam_group: { type: "IAMGroup", service: "iam", arn: (n, p) => `arn:aws:iam::${ACCOUNT_ID}:group${p}${n}` },
  aws_iam_policy: { type: "IAMPolicy", service: "iam", arn: (n, p) => `arn:aws:iam::${ACCOUNT_ID}:policy${p}${n}` },
  aws_s3_bucket: { type: "S3Bucket", service: "s3", arn: (n) => `arn:aws:s3:::${n}` },
  aws_instance: { type: "EC2Instance", service: "ec2", arn: (n) => `arn:aws:ec2:${REGION}:${ACCOUNT_ID}:instance/${n}` },
  aws_security_group: { type: "SecurityGroup", service: "ec2", arn: (n) => `arn:aws:ec2:${REGION}:${ACCOUNT_ID}:security-group/${n}` },
  aws_vpc: { type: "VPC", service: "vpc", arn: (n) => `arn:aws:ec2:${REGION}:${ACCOUNT_ID}:vpc/${n}` },
  aws_secretsmanager_secret: { type: "SensitiveResource", service: "secretsmanager", arn: (n) => `arn:aws:secretsmanager:${REGION}:${ACCOUNT_ID}:secret:${n}` },
  aws_kms_key: { type: "SensitiveResource", service: "kms", arn: (n) => `arn:aws:kms:${REGION}:${ACCOUNT_ID}:key/${n}` },
};

/** Resources that add detail to an asset instead of being one. */
const LINK_TYPES = new Set([
  "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy",
  "aws_iam_role_policy_attachment", "aws_iam_user_policy_attachment", "aws_iam_group_policy_attachment",
  "aws_iam_policy_attachment", "aws_iam_group_membership", "aws_iam_user_group_membership",
  "aws_iam_instance_profile", "aws_s3_bucket_acl", "aws_s3_bucket_policy",
  "aws_s3_bucket_public_access_block", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule",
]);

const NAMED_BY_ID = new Set(["aws_iam_user", "aws_iam_role", "aws_iam_group", "aws_s3_bucket"]);

function identify(type: string, label: string, v: Obj): Identity {
  const tagName = type === "aws_instance" || type === "aws_vpc" ? text(isObj(v.tags) ? v.tags.Name : null) : null;
  const name = text(type === "aws_s3_bucket" ? v.bucket : v.name) ?? tagName ?? label;
  const def = ASSET_TYPES[type];
  // Tag names can repeat, so machines and networks are told apart by their Terraform label.
  const key = type === "aws_instance" || type === "aws_vpc" ? label : name;
  return { name, id: text(v.arn) ?? (def ? def.arn(key, text(v.path) ?? "/") : `${type}.${label}`) };
}

/** What `aws_x.label.attr` means for something in the file. */
function attributeOf(type: string, who: Identity, attr: string): string | undefined {
  if (attr === "arn") return who.id;
  if (attr === "id") return NAMED_BY_ID.has(type) || type === "aws_iam_instance_profile" ? who.name : who.id;
  if (attr === "name" || (attr === "bucket" && type === "aws_s3_bucket")) return who.name;
  return undefined;
}

/** Converts a `data "aws_iam_policy_document"` block into policy JSON. */
function documentFromData(v: Record<string, Value>): Obj {
  if (v.source_policy_documents !== undefined || v.override_policy_documents !== undefined || v.dynamic !== undefined) {
    return {}; // built from parts we can't see: reported as unreadable
  }
  return {
    Version: "2012-10-17",
    Statement: objs(v.statement).map((s) => {
      const out: Obj = { Effect: s.effect ?? "Allow" };
      const copy: [string, string][] = [
        ["actions", "Action"], ["not_actions", "NotAction"], ["resources", "Resource"], ["not_resources", "NotResource"],
      ];
      for (const [from, to] of copy) if (s[from] !== undefined) out[to] = s[from];
      for (const [from, to] of [["principals", "Principal"], ["not_principals", "NotPrincipal"]]) {
        const blocks = objs(s[from]);
        if (blocks.length === 0) continue;
        const byType: Obj = {};
        for (const b of blocks) byType[String(b.type)] = [...list(byType[String(b.type)]), ...list(b.identifiers)];
        out[to] = byType["*"] ? "*" : byType;
      }
      if (s.condition !== undefined) {
        const cond: Record<string, Obj> = {};
        for (const c of objs(s.condition)) (cond[String(c.test)] ??= {})[String(c.variable)] = c.values;
        out.Condition = cond;
      }
      if (s.dynamic !== undefined) out.Effect = unresolved("dynamic block");
      return out;
    }),
  };
}

function resourcesFromHcl(source: string, warnings: string[]): TfResource[] {
  const root = parseHcl(source);
  const blocks = root.blocks.filter((b) => b.type === "resource" && b.labels.length === 2);
  if (blocks.length === 0) {
    throw new HclError('No valid Terraform `resource "<type>" "<name>"` blocks found in HCL input.');
  }
  const locals = new Map(root.blocks.filter((b) => b.type === "locals").flatMap((b) => [...b.body.attrs]));
  const defaults = new Map(
    root.blocks.filter((b) => b.type === "variable" && b.body.attrs.has("default"))
      .map((b) => [b.labels[0], b.body.attrs.get("default")!] as const)
  );
  const byAddress = new Map<string, Body>();
  for (const b of root.blocks) {
    if (b.type === "resource" || b.type === "data") byAddress.set(`${b.type}.${b.labels.join(".")}`, b.body);
  }

  const ev: Evaluator = new Evaluator(locals, defaults, (path) => {
    if (path[0] === "data") {
      const [, type, label, attr] = path.map(String);
      if (type === "aws_caller_identity" && attr === "account_id") return ACCOUNT_ID;
      if (type === "aws_partition" && attr === "partition") return "aws";
      const body = byAddress.get(`data.${type}.${label}`);
      if (type !== "aws_iam_policy_document" || attr !== "json" || !body) return undefined;
      return ev.guard<Value | undefined>(`data.${label}`, () => JSON.stringify(documentFromData(ev.body(body))), undefined);
    }
    const parts = path.filter((p) => typeof p === "string" && p !== "*") as string[];
    const [type, label, attr] = parts;
    const body = byAddress.get(`resource.${type}.${label}`);
    if (!body || parts.length !== 3) return undefined;
    return ev.guard<Value | undefined>(`${type}.${label}.${attr}`, () => {
      const naming: Obj = {};
      for (const k of ["name", "bucket", "path", "tags"]) {
        const e = body.attrs.get(k);
        if (e && k !== attr) naming[k] = ev.value(e);
        else if (e) return ev.value(e);
      }
      const known = attributeOf(type, identify(type, label, naming), attr);
      const own = body.attrs.get(attr);
      return known ?? (own ? ev.value(own) : undefined);
    }, undefined);
  });

  const out: TfResource[] = [];
  for (const b of blocks) {
    const [type, label] = b.labels;
    if (!ASSET_TYPES[type] && !LINK_TYPES.has(type)) {
      out.push({ type, label, values: {} });
      continue;
    }
    const values = ev.body(b.body);
    if (values.dynamic !== undefined) {
      warnings.push(`${type}.${label} uses dynamic blocks (${list(values.dynamic).join(", ")}), which can't be read from the file alone.`);
    }
    if (values.count !== undefined || values.for_each !== undefined) {
      warnings.push(`${type}.${label} uses count or for_each and is shown as one item.`);
    }
    out.push({ type, label, values, snippet: b.text });
  }
  for (const b of root.blocks) {
    if (b.type === "module") warnings.push(`Module "${b.labels[0] ?? ""}" is not in this file, so what it creates was not analysed.`);
  }
  for (const v of ev.defaultsUsed) warnings.push(`Used the default value of variable "${v}". The real value may differ.`);
  return out;
}

function resourcesFromPlan(plan: Obj): TfResource[] {
  const found: { raw: Obj; root: boolean }[] = [];
  const walk = (m: unknown, root: boolean, depth: number) => {
    if (!isObj(m) || depth > 50) return;
    for (const raw of objs(m.resources)) found.push({ raw, root });
    for (const child of objs(m.child_modules)) walk(child, false, depth + 1);
  };
  if (isObj(plan.planned_values)) walk(plan.planned_values.root_module, true, 0);
  if (found.length === 0) {
    for (const rc of objs(plan.resource_changes)) {
      const after = isObj(rc.change) ? rc.change.after : null;
      if (isObj(after)) found.push({ raw: { ...rc, values: after }, root: rc.module_address === undefined });
    }
  }
  const managed = found.filter(({ raw }) => raw.mode !== "data");
  if (managed.length === 0) throw new Error("Terraform plan JSON contains no resources to analyse.");
  const out = managed.map(({ raw, root }) => ({
    root,
    type: String(raw.type ?? ""),
    label: String(raw.name ?? "unnamed"),
    values: Object.fromEntries(Object.entries(isObj(raw.values) ? raw.values : {}).filter(([, v]) => v !== null)) as Obj,
  }));

  // Links to things that don't exist yet are blank in a plan; the configuration section names them.
  const config = isObj(plan.configuration) && isObj(plan.configuration.root_module) ? plan.configuration.root_module : {};
  for (const c of objs(config.resources)) {
    for (const res of out.filter((r) => r.root && r.type === c.type && r.label === c.name)) {
      for (const [key, e] of Object.entries(isObj(c.expressions) ? c.expressions : {})) {
        if (res.values[key] !== undefined || !isObj(e) || key === "policy" || key === "assume_role_policy") continue;
        const targets = list(e.references).map((r) => String(r).split(".")).filter((p) => p.length === 3);
        const vals = targets.flatMap(([type, label, attr]) => {
          const t = out.find((r) => r.root && r.type === type && r.label === label.replace(/\[.*$/, ""));
          return t ? [attributeOf(type, identify(type, t.label, t.values), attr) ?? unresolved(`${type}.${label}`)] : [];
        });
        if (vals.length > 0) res.values[key] = vals.length === 1 ? vals[0] : vals;
      }
    }
  }
  return out;
}

const isWorldCidr = (v: unknown) => v === "0.0.0.0/0" || v === "::/0";

function ingressRules(v: Obj): Obj[] {
  const cidrs = [...list(v.cidr_blocks), ...list(v.ipv6_cidr_blocks), ...list(v.cidr_ipv4), ...list(v.cidr_ipv6)];
  return cidrs.map((cidr) => ({
    port: v.from_port ?? null,
    to_port: v.to_port ?? v.from_port ?? null,
    protocol: String(v.protocol ?? v.ip_protocol ?? "tcp"),
    cidr,
  }));
}

const isAnyone = (s: Obj) =>
  s.Effect === "Allow" && s.Condition === undefined &&
  (s.Principal === "*" || (isObj(s.Principal) && list(s.Principal.AWS).includes("*")));

function buildAssets(resources: TfResource[], warnings: string[], unsupported: string[]): CloudAsset[] {
  const assets: CloudAsset[] = [];
  const buckets = new Map<string, { acl: boolean; policy: boolean; block: Obj }>();

  for (const { type, label, values: v, snippet } of resources) {
    const def = ASSET_TYPES[type];
    if (!def) {
      if (LINK_TYPES.has(type)) continue;
      unsupported.push(`${type}.${label}`);
      warnings.push(`Unsupported Terraform resource type '${type}' (${label}) was skipped.`);
      continue;
    }
    const { id, name } = identify(type, label, v);
    if (assets.some((a) => a.id === id)) {
      warnings.push(`${type}.${label} has the same name as another resource and was skipped.`);
      continue;
    }
    const where = `${type}.${label}`;
    const asset = makeAsset(id, name, def.type, def.service, {
      raw_evidence: { terraform_type: type, terraform_label: label, ...(snippet ? { hcl_snippet: snippet } : { values: v }) },
    });
    if (isObj(v.tags)) {
      asset.tags = Object.fromEntries(Object.entries(v.tags).map(([k, t]) => [k, String(t)]));
    }
    if (def.type === "S3Bucket" || def.type === "SensitiveResource") asset.sensitivity = dataSensitivity(name, def.type);
    if (def.type === "S3Bucket") {
      buckets.set(id, { acl: ["public-read", "public-read-write"].includes(String(v.acl)), policy: false, block: {} });
      if (v.policy !== undefined) asset.resource_policy = readPolicy(v.policy, where, warnings);
    }
    if (def.type === "IAMPolicy") asset.document = readPolicy(v.policy, where, warnings);
    if (def.type === "IAMRole") {
      asset.trust_policy = readPolicy(v.assume_role_policy, `${where} (who can use it)`, warnings);
      for (const p of objs(v.inline_policy).filter((p) => p.policy)) {
        const document = readPolicy(p.policy, where, warnings);
        if (document) asset.inline_policies.push({ name: String(p.name ?? "inline"), document });
      }
    }
    if (def.type === "SecurityGroup") {
      asset.network_config = { vpc_id: v.vpc_id, ingress_rules: objs(v.ingress).flatMap(ingressRules) };
    }
    if (def.type === "EC2Instance") {
      const tokens = objs(v.metadata_options)[0]?.http_tokens;
      asset.network_config = {
        security_groups: [...list(v.vpc_security_group_ids), ...list(v.security_groups)],
        ...(tokens === "optional" ? { imdsv1_enabled: true } : {}),
      };
    }
    assets.push(asset);
  }

  const find = (type: NodeType, ref: unknown, where: string): CloudAsset | undefined => {
    const hit = assets.find((a) => a.type === type && (a.id === ref || a.name === ref));
    if (!hit) warnings.push(`${where} refers to something that isn't in this file, so that link was not analysed.`);
    return hit;
  };
  const attach = (owner: CloudAsset | undefined, ref: unknown, where: string) => {
    if (!owner) return;
    if (ref === ADMIN_POLICY_ARN && !assets.some((a) => a.id === ref)) {
      assets.push(
        makeAsset(ADMIN_POLICY_ARN, "AdministratorAccess", "IAMPolicy", "iam", {
          document: { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] },
          raw_evidence: { source: "AWS managed policy" },
        })
      );
    }
    if (typeof ref === "string" && ref.startsWith("arn:aws:iam::aws:policy/") && ref !== ADMIN_POLICY_ARN) {
      warnings.push(`${owner.name} has the AWS managed policy ${ref.split("/").pop()}, whose permissions are not in this file and were not analysed.`);
      return;
    }
    const policy = find("IAMPolicy", ref, where);
    if (policy && !owner.attached_policies.includes(policy.id)) owner.attached_policies.push(policy.id);
  };
  const join = (user: CloudAsset | undefined, group: CloudAsset | undefined) => {
    if (user && group && !user.groups.includes(group.id)) user.groups.push(group.id);
  };
  const profiles = new Map<string, unknown>();

  for (const { type, label, values: v } of resources) {
    const where = `${type}.${label}`;
    const owner = (["role", "user", "group"] as const).find((k) => type.startsWith(`aws_iam_${k}_policy`));
    if (owner) {
      const kind: NodeType = owner === "role" ? "IAMRole" : owner === "user" ? "IAMUser" : "IAMGroup";
      const target = find(kind, v[owner], where);
      if (type.endsWith("_attachment")) attach(target, v.policy_arn, where);
      else {
        const document = readPolicy(v.policy, where, warnings);
        if (target && document) target.inline_policies.push({ name: text(v.name) ?? label, document });
      }
    } else if (type === "aws_iam_policy_attachment") {
      for (const [key, kind] of [["roles", "IAMRole"], ["users", "IAMUser"], ["groups", "IAMGroup"]] as const) {
        for (const ref of list(v[key])) attach(find(kind, ref, where), v.policy_arn, where);
      }
    } else if (type === "aws_iam_group_membership") {
      for (const u of list(v.users)) join(find("IAMUser", u, where), find("IAMGroup", v.group, where));
    } else if (type === "aws_iam_user_group_membership") {
      for (const g of list(v.groups)) join(find("IAMUser", v.user, where), find("IAMGroup", g, where));
    } else if (type === "aws_iam_instance_profile") {
      profiles.set(identify(type, label, v).name, v.role);
    } else if (type === "aws_iam_role") {
      const me = assets.find((a) => a.id === identify(type, label, v).id);
      for (const arn of list(v.managed_policy_arns)) attach(me, arn, where);
    } else if (type.startsWith("aws_s3_bucket_")) {
      const bucket = find("S3Bucket", v.bucket, where);
      const state = bucket && buckets.get(bucket.id);
      if (!bucket || !state) continue;
      if (type === "aws_s3_bucket_acl") state.acl ||= ["public-read", "public-read-write"].includes(String(v.acl));
      else if (type === "aws_s3_bucket_policy") bucket.resource_policy = readPolicy(v.policy, where, warnings);
      else state.block = v;
    } else if (type === "aws_vpc_security_group_ingress_rule" || (type === "aws_security_group_rule" && v.type === "ingress")) {
      const sg = find("SecurityGroup", v.security_group_id, where);
      if (sg) (sg.network_config.ingress_rules as Obj[]).push(...ingressRules(v));
    }
  }

  for (const { type, label, values: v } of resources) {
    if (type !== "aws_instance" || v.iam_instance_profile === undefined) continue;
    const role = find("IAMRole", profiles.get(String(v.iam_instance_profile)), `${type}.${label} (instance profile)`);
    const me = assets.find((a) => a.id === identify(type, label, v).id);
    if (role && me) me.associated_identity = role.id;
  }

  for (const a of assets) {
    if (a.type === "SecurityGroup") {
      a.is_public = (a.network_config.ingress_rules as Obj[]).some((r) => isWorldCidr(r.cidr));
    }
    const state = buckets.get(a.id);
    if (state) {
      const { block } = state;
      state.policy = objs(a.resource_policy?.Statement).some(isAnyone);
      const aclBlocked = block.block_public_acls === true || block.ignore_public_acls === true;
      const policyBlocked = block.block_public_policy === true || block.restrict_public_buckets === true;
      a.is_public = (state.acl && !aclBlocked) || (state.policy && !policyBlocked);
    }
    if (a.type === "IAMRole") {
      const docs = [
        ...a.inline_policies.map((p) => p.document),
        ...a.attached_policies.map((id) => assets.find((p) => p.id === id)?.document),
      ];
      const admin = docs.flatMap((d) => (isObj(d) ? objs(d.Statement) : [])).some(
        (s) => s.Effect === "Allow" && list(s.Resource).includes("*") && list(s.Action).some((x) => ["*", "*:*", "iam:*"].includes(String(x)))
      );
      if (admin) a.sensitivity = "critical";
    }
  }
  return assets;
}

export function importTerraform(source: string | Obj): ImportedEnvironment {
  const warnings: string[] = [];
  const unsupportedResources: string[] = [];
  const isPlan = typeof source !== "string";
  const resources = isPlan ? resourcesFromPlan(source) : resourcesFromHcl(source, warnings);
  const assets = buildAssets(resources, warnings, unsupportedResources);
  if (assets.length === 0) {
    throw new Error(`This Terraform has no resources CloudPath can analyse. Supported types: ${Object.keys(ASSET_TYPES).join(", ")}.`);
  }
  addExternalPrincipals(assets, warnings);
  return {
    organization: isPlan ? "Terraform Plan Environment" : "Imported Terraform Workspace",
    accountId: ACCOUNT_ID,
    region: REGION,
    sourceType: isPlan ? "terraform_plan_json" : "terraform_hcl",
    assets,
    warnings: [...new Set(warnings)],
    unsupportedResources,
  };
}

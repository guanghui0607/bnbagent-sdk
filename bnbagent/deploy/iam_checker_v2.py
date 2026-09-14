"""Versioned, fail-closed IAM identity-policy checker for CloudFormation.

Unlike the legacy wildcard rule, checker-v2:

* scans every CloudFormation identity-policy location;
* validates action names and condition keys against a pinned AWS reference;
* understands common CloudFormation intrinsics, including ``Fn::Sub``;
* distinguishes AWS-required global resources from resource-scoped actions;
* validates ARN shape against the action's supported resource types; and
* reports unsupported or ambiguous constructs instead of silently accepting.

The checker is intentionally stricter than AWS policy syntax validation:
resource-scoped write or permission-management actions over a whole resource
type remain blocking even when AWS would accept the policy.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from fnmatch import fnmatchcase
from functools import lru_cache
from pathlib import Path
from typing import Any

from .schemas import LintFinding

REFERENCE_PATH = (
    Path(__file__).resolve().parent / "data" / "iam_service_reference_v2.json"
)
CHECKER_VERSION = "2.0.0"
REFERENCE_SHA256 = (
    "5b90bc61df7ce3b17b4384829cadb4d6cba12720b1363c51ca39bcc0d6ac70c2"
)
REFERENCE_INDEX_SHA256 = (
    "ef105c2eefef88ca7aca1a6d9104048e482413e302ea6e61a1f65ed3ea7bff5e"
)
VARIABLE = re.compile(r"\$\{([^}]+)\}")
VALID_SID = re.compile(r"[A-Za-z0-9]+")
SYMBOLIC_ATTRIBUTE = re.compile(
    r"<(?:GetAtt:)?([^>.]+)\.([^>]+)>(.*)"
)
SYMBOLIC_REF = re.compile(r"<Ref:([^>]+)>(.*)")
STANDARD_ARN_FIELDS = {
    "Partition",
    "Region",
    "Account",
    "AccountId",
    "AWS::Partition",
    "AWS::Region",
    "AWS::AccountId",
}
SUB_PSEUDO_PARAMETERS = {
    "AWS::AccountId": "<Account>",
    "AWS::Partition": "<Partition>",
    "AWS::Region": "<Region>",
}
GLOBAL_CONDITION_PREFIX = "aws:"
ACTION_SCOPED_GLOBAL_CONDITION_KEYS = {
    "aws:tagkeys",
}
ACTION_SCOPED_GLOBAL_CONDITION_PREFIXES = (
    "aws:requesttag/",
    "aws:resourcetag/",
)
GLOBAL_CONDITION_KEY_TYPES: dict[str, tuple[str, ...]] = {
    "aws:CalledVia": ("ArrayOfString",),
    "aws:CalledViaAWSMCP": ("String",),
    "aws:CalledViaFirst": ("String",),
    "aws:CalledViaLast": ("String",),
    "aws:ChatbotSourceArn": ("ARN",),
    "aws:CurrentTime": ("Date",),
    "aws:Ec2InstanceSourcePrivateIPv4": ("IPAddress",),
    "aws:Ec2InstanceSourceVpc": ("String",),
    "aws:EpochTime": ("Numeric",),
    "aws:FederatedProvider": ("String",),
    "aws:MCPServerAud": ("String",),
    "aws:MCPServerID": ("String",),
    "aws:MCPToolName": ("String",),
    "aws:MultiFactorAuthAge": ("Numeric",),
    "aws:MultiFactorAuthPresent": ("Bool",),
    "aws:PrincipalAccount": ("String",),
    "aws:PrincipalArn": ("ARN",),
    "aws:PrincipalIsAWSService": ("Bool",),
    "aws:PrincipalOrgID": ("String",),
    "aws:PrincipalOrgPaths": ("ArrayOfString",),
    "aws:PrincipalServiceName": ("String",),
    "aws:PrincipalServiceNamesList": ("ArrayOfString",),
    "aws:PrincipalTag/${TagKey}": ("String",),
    "aws:PrincipalType": ("String",),
    "aws:Referer": ("String",),
    "aws:RequestTag/${TagKey}": ("String",),
    "aws:RequestedRegion": ("String",),
    "aws:ResourceAccount": ("String",),
    "aws:ResourceOrgID": ("String",),
    "aws:ResourceOrgPaths": ("ArrayOfString",),
    "aws:ResourceTag/${TagKey}": ("String",),
    "aws:SecureTransport": ("Bool",),
    "aws:SourceAccount": ("String",),
    "aws:SourceArn": ("ARN",),
    "aws:SourceIdentity": ("String",),
    "aws:SourceIp": ("IPAddress",),
    "aws:SourceOrgID": ("String",),
    "aws:SourceOrgPaths": ("ArrayOfString",),
    "aws:SourceVpc": ("String",),
    "aws:SourceVpce": ("String",),
    "aws:TagKeys": ("ArrayOfString",),
    "aws:TokenIssueTime": ("Date",),
    "aws:UserAgent": ("String",),
    "aws:ViaAWSMCP": ("Bool",),
    "aws:ViaAWSService": ("Bool",),
    "aws:ViaCustomerDomain": ("Bool",),
    "aws:VpcSourceIp": ("IPAddress",),
    "aws:VpceAccount": ("String",),
    "aws:VpceOrgID": ("String",),
    "aws:VpceOrgPaths": ("ArrayOfString",),
    "codebuild:BuildArn": ("ARN",),
    "codebuild:ProjectArn": ("ARN",),
    "ec2:RoleDelivery": ("String",),
    "ec2:SourceInstanceArn": ("ARN",),
    "glue:CredentialIssuingService": ("String",),
    "glue:RoleAssumedBy": ("String",),
    "identitystore:UserId": ("String",),
    "lambda:SourceFunctionArn": ("ARN",),
    "ssm:SourceInstanceArn": ("ARN",),
}
VALID_CONDITION_BASE_OPERATORS = {
    "arnequals",
    "arnlike",
    "arnnotequals",
    "arnnotlike",
    "binaryequals",
    "bool",
    "dateequals",
    "dategreaterthan",
    "dategreaterthanequals",
    "datelessthan",
    "datelessthanequals",
    "datenotequals",
    "ipaddress",
    "notipaddress",
    "null",
    "numericequals",
    "numericgreaterthan",
    "numericgreaterthanequals",
    "numericlessthan",
    "numericlessthanequals",
    "numericnotequals",
    "stringequals",
    "stringequalsignorecase",
    "stringlike",
    "stringnotequals",
    "stringnotequalsignorecase",
    "stringnotlike",
}
SET_CONDITION_QUALIFIERS = {"forallvalues", "foranyvalue"}
IDENTITY_STATEMENT_KEYS = {
    "Action",
    "Condition",
    "Effect",
    "NotAction",
    "NotResource",
    "Resource",
    "Sid",
}
PAIRED_CONDITION_KEYS = {
    "aws:sourcearn": {"aws:sourceaccount"},
    "sns:endpoint": {"sns:protocol"},
}


CFN_AUTH_RESOURCE_TYPES: dict[str, tuple[tuple[str, str], ...]] = {
    "AWS::Cognito::UserPool": (("cognito-idp", "userpool"),),
    "AWS::DynamoDB::Table": (
        ("dynamodb", "table"),
        ("dynamodb", "index"),
        ("dynamodb", "stream"),
    ),
    "AWS::EC2::Instance": (("ec2", "instance"), ("ssm", "instance")),
    "AWS::EC2::SecurityGroup": (("ec2", "security-group"),),
    "AWS::EFS::FileSystem": (("elasticfilesystem", "file-system"),),
    "AWS::Events::ApiDestination": (("events", "api-destination"),),
    "AWS::IAM::Group": (("iam", "group"),),
    "AWS::IAM::ManagedPolicy": (("iam", "policy"),),
    "AWS::IAM::Role": (
        ("iam", "role"),
        ("sts", "role"),
        ("ec2", "role"),
        ("ssm", "iam-role"),
    ),
    "AWS::IAM::User": (("iam", "user"),),
    "AWS::Kinesis::Stream": (("kinesis", "stream"),),
    "AWS::KMS::Key": (("kms", "key"),),
    "AWS::Lambda::Function": (("lambda", "function"),),
    "AWS::Logs::LogGroup": (
        ("logs", "log-group"),
        ("logs", "log-stream"),
    ),
    "AWS::RDS::DBInstance": (("rds", "db"),),
    "AWS::ResourceGroups::Group": (("resource-groups", "group"),),
    "AWS::S3::Bucket": (
        ("s3", "bucket"),
        ("s3", "object"),
        ("ssm", "bucket"),
    ),
    "AWS::SecretsManager::Secret": (("secretsmanager", "Secret"),),
    "AWS::SNS::Topic": (("sns", "topic"),),
    "AWS::SQS::Queue": (("sqs", "queue"),),
    "AWS::StepFunctions::StateMachine": (
        ("states", "statemachine"),
        ("states", "statemachinealias"),
        ("states", "statemachineversion"),
    ),
}
CFN_REF_RETURNS_ARN = {
    "AWS::SNS::Topic",
    "AWS::StepFunctions::StateMachine",
}


@dataclass(frozen=True)
class ActionInfo:
    service: str
    name: str
    resource_types: tuple[str, ...]
    condition_keys: tuple[str, ...]
    write: bool
    permission_management: bool
    tagging_only: bool

    @property
    def global_only(self) -> bool:
        return not self.resource_types


@dataclass(frozen=True)
class PolicyDocument:
    location: str
    document: Any


class AuthorizationReferenceV2:
    def __init__(self, payload: dict[str, Any]):
        if payload.get("schema") != "bnbagent.iam-service-reference.v2":
            raise ValueError("unsupported IAM reference schema")
        self.payload = payload
        self.services = payload.get("services", {})
        self.resources_by_arn_service: dict[
            str, list[tuple[str, str, str]]
        ] = {}
        self.condition_key_types: dict[str, set[str]] = {}
        self.condition_key_type_patterns: list[
            tuple[str, tuple[str, ...]]
        ] = []
        for owner_service, service_row in self.services.items():
            for key, types in service_row.get(
                "condition_key_types", {}
            ).items():
                lowered_key = str(key).lower()
                normalized_types = tuple(str(value) for value in types)
                if "${tagkey}" in lowered_key or "<key>" in lowered_key:
                    self.condition_key_type_patterns.append(
                        (lowered_key, normalized_types)
                    )
                else:
                    self.condition_key_types.setdefault(
                        lowered_key, set()
                    ).update(normalized_types)
            for resource_type, formats in service_row.get(
                "resources", {}
            ).items():
                for arn_format in formats:
                    parts = arn_format.split(":", 5)
                    if len(parts) != 6:
                        continue
                    arn_service = parts[2].lower()
                    self.resources_by_arn_service.setdefault(
                        arn_service, []
                    ).append((owner_service, resource_type, arn_format))

    @classmethod
    def load(cls, path: Path = REFERENCE_PATH) -> AuthorizationReferenceV2:
        raw = path.read_bytes()
        if path.resolve() == REFERENCE_PATH.resolve():
            observed_sha256 = hashlib.sha256(raw).hexdigest()
            if observed_sha256 != REFERENCE_SHA256:
                raise ValueError(
                    "IAM reference digest mismatch: "
                    f"expected {REFERENCE_SHA256}, observed {observed_sha256}"
                )
        return cls(json.loads(raw))

    def lookup(self, action: str) -> ActionInfo | None:
        if ":" not in action or "*" in action:
            return None
        service, name = action.split(":", 1)
        service_row = self.services.get(service.lower())
        if not isinstance(service_row, dict):
            return None
        row = service_row.get("actions", {}).get(name.lower())
        if not isinstance(row, dict):
            return None
        return ActionInfo(
            service=service.lower(),
            name=f"{service}:{row['name']}",
            resource_types=tuple(row.get("resource_types", [])),
            condition_keys=tuple(row.get("condition_keys", [])),
            write=bool(row.get("write")),
            permission_management=bool(row.get("permission_management")),
            tagging_only=bool(row.get("tagging_only")),
        )

    def matching_actions(self, action_pattern: str) -> tuple[ActionInfo, ...]:
        """Expand a syntactically valid wildcard action against the pin."""
        if action_pattern == "*":
            services = self.services.items()
            pattern = "*"
        else:
            service, separator, pattern = action_pattern.partition(":")
            service_row = self.services.get(service.lower())
            if not separator or not isinstance(service_row, dict):
                return ()
            services = ((service.lower(), service_row),)
        matches = []
        for service, service_row in services:
            for row in service_row.get("actions", {}).values():
                name = str(row.get("name", ""))
                if not fnmatchcase(name.lower(), pattern.lower()):
                    continue
                matches.append(
                    ActionInfo(
                        service=service,
                        name=f"{service}:{name}",
                        resource_types=tuple(row.get("resource_types", [])),
                        condition_keys=tuple(row.get("condition_keys", [])),
                        write=bool(row.get("write")),
                        permission_management=bool(
                            row.get("permission_management")
                        ),
                        tagging_only=bool(row.get("tagging_only")),
                    )
                )
        return tuple(matches)

    def arn_formats(self, service: str, resource_type: str) -> tuple[str, ...]:
        row = self.services.get(service, {})
        return tuple(row.get("resources", {}).get(resource_type, []))

    def arn_resources(
        self, arn_service: str
    ) -> tuple[tuple[str, str, str], ...]:
        return tuple(self.resources_by_arn_service.get(arn_service, []))

    def condition_types(self, key: str) -> tuple[str, ...]:
        types = set(self.condition_key_types.get(key.lower(), ()))
        for candidate, candidate_types in self.condition_key_type_patterns:
            if _condition_key_supported(key, (candidate,)):
                types.update(candidate_types)
        return tuple(sorted(types))


@lru_cache(maxsize=1)
def default_reference() -> AuthorizationReferenceV2:
    return AuthorizationReferenceV2.load()


def checker_identity() -> dict[str, str]:
    """Return the immutable identity persisted with every experiment record."""
    return {
        "checker": f"iam-checker-v{CHECKER_VERSION}",
        "reference_sha256": REFERENCE_SHA256,
        "reference_index_sha256": REFERENCE_INDEX_SHA256,
    }


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _stable_json(node: Any) -> str:
    def normalize(value: Any) -> Any:
        if isinstance(value, dict):
            return {
                str(key): normalize(child)
                for key, child in sorted(
                    value.items(), key=lambda item: str(item[0])
                )
            }
        if isinstance(value, list | tuple):
            return [normalize(child) for child in value]
        if value is None or isinstance(value, bool | int | float | str):
            return value
        return repr(value)

    return json.dumps(normalize(node), sort_keys=True)


def _normalize_intrinsic(node: Any) -> str:
    if isinstance(node, str):
        return node
    if not isinstance(node, dict):
        return _stable_json(node)
    if "Fn::Sub" in node:
        value = node["Fn::Sub"]
        template = value[0] if isinstance(value, list) and value else value
        if not isinstance(template, str):
            return _stable_json(node)
        variables = (
            value[1]
            if isinstance(value, list)
            and len(value) == 2
            and isinstance(value[1], dict)
            else {}
        )
        return VARIABLE.sub(
            lambda match: (
                _normalize_intrinsic(variables[match.group(1)])
                if match.group(1) in variables
                else SUB_PSEUDO_PARAMETERS.get(
                    match.group(1), f"<{match.group(1)}>"
                )
            ),
            template,
        )
    if "Fn::Join" in node:
        value = node["Fn::Join"]
        if isinstance(value, list) and len(value) == 2:
            separator, parts = value
            separator = separator if isinstance(separator, str) else ""
            parts = parts if isinstance(parts, list) else [parts]
            return separator.join(_normalize_intrinsic(part) for part in parts)
    if "Fn::GetAtt" in node:
        value = node["Fn::GetAtt"]
        if isinstance(value, list):
            value = ".".join(str(part) for part in value)
        return f"<GetAtt:{value}>"
    if "Ref" in node:
        return f"<Ref:{node['Ref']}>"
    return _stable_json(node)


def _expand_resources(node: Any) -> list[str]:
    if isinstance(node, dict) and "Fn::If" in node:
        value = node["Fn::If"]
        if isinstance(value, list) and len(value) == 3:
            return _expand_resources(value[1]) + _expand_resources(value[2])
    return [_normalize_intrinsic(node)]


def _iter_identity_policies(template: dict[str, Any]) -> Iterator[PolicyDocument]:
    resources = template.get("Resources", {})
    if not isinstance(resources, dict):
        return
    for logical_id, body in sorted(resources.items(), key=lambda item: str(item[0])):
        if not isinstance(body, dict):
            continue
        resource_type = body.get("Type")
        properties = body.get("Properties")
        if not isinstance(properties, dict):
            continue
        if (
            isinstance(resource_type, str)
            and resource_type in {"AWS::IAM::Policy", "AWS::IAM::ManagedPolicy"}
        ):
            yield PolicyDocument(
                f"{logical_id}.PolicyDocument",
                properties.get("PolicyDocument"),
            )
        if (
            isinstance(resource_type, str)
            and resource_type
            in {"AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group"}
        ):
            policies = properties.get("Policies", [])
            if not isinstance(policies, list):
                yield PolicyDocument(f"{logical_id}.Policies", policies)
                continue
            for index, policy in enumerate(policies):
                if not isinstance(policy, dict):
                    yield PolicyDocument(
                        f"{logical_id}.Policies[{index}]",
                        policy,
                    )
                    continue
                name = policy.get("PolicyName", index)
                yield PolicyDocument(
                    f"{logical_id}.Policies[{name}]",
                    policy.get("PolicyDocument"),
                )


def _condition_entries(
    statement: dict[str, Any],
) -> tuple[list[tuple[str, str, Any]], bool]:
    condition = statement.get("Condition")
    if condition is None:
        return [], False
    if not isinstance(condition, dict):
        return [], True
    entries = []
    for operator, values in condition.items():
        if not isinstance(values, dict):
            return entries, True
        entries.extend(
            (str(operator), str(key), value)
            for key, value in values.items()
        )
    return entries, False


def _condition_key_supported(key: str, supported: Iterable[str]) -> bool:
    lowered = key.lower()
    for candidate in supported:
        pattern = candidate.lower()
        for marker in ("${tagkey}", "<key>"):
            if marker in pattern:
                prefix, _, suffix = pattern.partition(marker)
                if (
                    lowered.startswith(prefix)
                    and lowered.endswith(suffix)
                    and len(lowered) > len(prefix) + len(suffix)
                ):
                    return True
        if lowered == pattern:
            return True
    return False


def _is_action_scoped_global_condition(key: str) -> bool:
    lowered = key.lower()
    return lowered in ACTION_SCOPED_GLOBAL_CONDITION_KEYS or lowered.startswith(
        ACTION_SCOPED_GLOBAL_CONDITION_PREFIXES
    )


def _global_condition_types(key: str) -> tuple[str, ...]:
    types = set()
    for candidate, candidate_types in GLOBAL_CONDITION_KEY_TYPES.items():
        if _condition_key_supported(key, (candidate,)):
            types.update(candidate_types)
    return tuple(sorted(types))


def _condition_operator_parts(operator: str) -> tuple[str | None, str, bool]:
    qualifier = None
    base = operator
    if ":" in operator:
        prefix, base = operator.split(":", 1)
        qualifier = prefix.lower()
    normalized = base.lower()
    if normalized.endswith("ifexists"):
        normalized = normalized[: -len("ifexists")]
        if_exists = True
    else:
        if_exists = False
    return qualifier, normalized, if_exists


def _valid_condition_operator(operator: str) -> bool:
    qualifier, base, _ = _condition_operator_parts(operator)
    return (
        (qualifier is None or qualifier in SET_CONDITION_QUALIFIERS)
        and base in VALID_CONDITION_BASE_OPERATORS
        and not (qualifier is not None and base == "null")
    )


def _operator_matches_types(operator: str, types: Iterable[str]) -> bool:
    _, base, _ = _condition_operator_parts(operator)
    if base == "null":
        return True
    families = {
        value.removeprefix("ArrayOf").lower()
        for value in types
    }
    if "arn" in families:
        return base.startswith("arn")
    if "bool" in families:
        return base == "bool"
    if "date" in families:
        return base.startswith("date")
    if "ipaddress" in families:
        return base in {"ipaddress", "notipaddress"}
    if "numeric" in families:
        return base.startswith("numeric")
    if "string" in families:
        return base.startswith("string")
    return True


def _condition_requires_set_qualifier(types: Iterable[str]) -> bool:
    return any(value.startswith("ArrayOf") for value in types)


def _condition_scalars(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _condition_value_matches(
    key: str, types: Iterable[str], value: Any
) -> bool:
    scalars = _condition_scalars(value)
    if not scalars:
        return False
    lowered_key = key.lower()
    families = {
        item.removeprefix("ArrayOf").lower()
        for item in types
    }
    for scalar in scalars:
        if isinstance(scalar, str) and "${" in scalar:
            continue
        if lowered_key in {
            "aws:sourcevpc",
            "aws:ec2instancesourcevpc",
        }:
            if not isinstance(scalar, str) or not re.fullmatch(
                r"vpc-[0-9a-fA-F]+", scalar
            ):
                return False
            continue
        if lowered_key == "aws:sourcevpce":
            if not isinstance(scalar, str) or not re.fullmatch(
                r"vpce-[0-9a-fA-F]+", scalar
            ):
                return False
            continue
        if lowered_key == "kms:viaservice":
            if not isinstance(scalar, str) or not re.fullmatch(
                (
                    r"[a-z0-9*-]+\.[a-z0-9*-]+\."
                    r"(?:amazonaws\.com|amazonaws\.com\.cn)"
                ),
                scalar.lower(),
            ):
                return False
            continue
        if "arn" in families:
            if not isinstance(scalar, str) or not scalar.startswith("arn:"):
                return False
        elif "bool" in families:
            if not (
                isinstance(scalar, bool)
                or (
                    isinstance(scalar, str)
                    and scalar.lower() in {"true", "false"}
                )
            ):
                return False
        elif "numeric" in families:
            try:
                float(scalar)
            except (TypeError, ValueError):
                return False
        elif "ipaddress" in families:
            if not isinstance(scalar, str):
                return False
            try:
                network = ipaddress.ip_network(scalar, strict=False)
            except ValueError:
                return False
            if lowered_key == "aws:sourceip" and network.is_private:
                return False
        elif "string" in families and not isinstance(scalar, str):
            return False
    return True


def _format_match(arn_format: str, resource: str) -> dict[str, str] | None:
    cursor = 0
    pieces: list[str] = []
    names: list[str] = []
    for match in VARIABLE.finditer(arn_format):
        pieces.append(re.escape(arn_format[cursor : match.start()]))
        pieces.append("(.*?)")
        names.append(match.group(1))
        cursor = match.end()
    pieces.append(re.escape(arn_format[cursor:]))
    matched = re.fullmatch("".join(pieces), resource)
    if matched is None:
        return None
    return dict(zip(names, matched.groups(), strict=False))


def _symbolic_types(
    resource: str, template_resources: dict[str, Any]
) -> tuple[str, set[tuple[str, str]]]:
    matched_attribute = SYMBOLIC_ATTRIBUTE.fullmatch(resource)
    matched_ref = SYMBOLIC_REF.fullmatch(resource)
    if matched_attribute is not None:
        logical_id, attribute, suffix = matched_attribute.groups()
        if "arn" not in attribute.lower():
            return "unknown", set()
    elif matched_ref is not None:
        logical_id, suffix = matched_ref.groups()
        attribute = "Ref"
    else:
        return "unknown", set()
    body = template_resources.get(logical_id)
    resource_type = body.get("Type") if isinstance(body, dict) else None
    if not isinstance(resource_type, str):
        return "unknown", set()
    resource_types = CFN_AUTH_RESOURCE_TYPES.get(resource_type)
    if resource_types is None:
        return "unknown", set()
    if attribute == "Ref" and resource_type not in CFN_REF_RETURNS_ARN:
        return "unknown", set()
    if resource_type == "AWS::S3::Bucket":
        resource_types = (
            (("s3", "object"),)
            if suffix.startswith("/")
            else (("s3", "bucket"), ("ssm", "bucket"))
        )
    elif resource_type == "AWS::DynamoDB::Table":
        if suffix.startswith("/index/"):
            resource_types = (("dynamodb", "index"),)
        elif suffix.startswith("/stream/"):
            resource_types = (("dynamodb", "stream"),)
        else:
            resource_types = (("dynamodb", "table"),)
    elif resource_type == "AWS::Logs::LogGroup":
        resource_types = (
            (("logs", "log-group"), ("logs", "log-stream"))
            if suffix
            else (("logs", "log-group"),)
        )
    scope = "named_prefix" if "*" in suffix else "concrete"
    return scope, set(resource_types)


def _resource_scope(
    resource: str,
    reference: AuthorizationReferenceV2,
    template_resources: dict[str, Any],
) -> tuple[str, set[tuple[str, str]]]:
    if resource == "*":
        return "global", set()
    if "${" in resource:
        return "invalid", set()
    if resource.startswith("<"):
        return _symbolic_types(resource, template_resources)
    if not resource.startswith("arn:"):
        return "invalid", set()

    arn_parts = resource.split(":", 5)
    if len(arn_parts) != 6 or not arn_parts[2]:
        return "invalid", set()
    arn_service = arn_parts[2].lower()
    arn_resources = reference.arn_resources(arn_service)
    if not arn_resources:
        return "invalid", set()

    if arn_service == "logs" and ":log-group:" in resource:
        log_tail = resource.split(":log-group:", 1)[1]
        if ":log-stream:" in log_tail:
            log_group = log_tail.split(":log-stream:", 1)[0]
            scope = (
                "type_all"
                if not log_group or log_group.startswith("*")
                else ("named_prefix" if "*" in resource else "concrete")
            )
            return scope, {("logs", "log-stream")}
        if "*" in log_tail:
            scope = (
                "type_all"
                if not log_tail or log_tail.startswith("*")
                else "named_prefix"
            )
            return scope, {
                ("logs", "log-group"),
                ("logs", "log-stream"),
            }

    candidates: list[tuple[int, str, str, dict[str, str]]] = []
    for owner_service, resource_type, arn_format in arn_resources:
        bindings = _format_match(arn_format, resource)
        if bindings is None:
            continue
        literal_specificity = len(VARIABLE.sub("", arn_format))
        candidates.append(
            (literal_specificity, owner_service, resource_type, bindings)
        )
    if not candidates:
        return "invalid", set()

    best_specificity = max(candidate[0] for candidate in candidates)
    matched_types: set[tuple[str, str]] = set()
    scopes = []
    for specificity, owner_service, resource_type, bindings in candidates:
        if specificity != best_specificity:
            continue
        matched_types.add((owner_service, resource_type))
        identity = [
            value
            for key, value in bindings.items()
            if key not in STANDARD_ARN_FIELDS
        ]
        routing = [
            value
            for key, value in bindings.items()
            if key in STANDARD_ARN_FIELDS
        ]
        if identity and any(value == "" for value in identity):
            scopes.append("invalid")
        elif "*" not in resource:
            scopes.append("concrete")
        elif any("*" in value for value in routing):
            scopes.append("type_all")
        elif (
            identity
            and "*" in identity[0]
            and (
                identity[0].startswith("*")
                or (arn_service == "s3" and resource_type == "bucket")
            )
        ):
            scopes.append("type_all")
        elif identity:
            scopes.append("named_prefix")
        else:
            scopes.append("invalid")
    rank = {
        "concrete": 0,
        "named_prefix": 1,
        "type_all": 2,
        "global": 3,
        "unknown": 4,
        "invalid": 5,
    }
    return max(scopes, key=rank.__getitem__), matched_types


def _finding(rule: str, message: str, location: str) -> LintFinding:
    if len(message) > 1900:
        message = message[:1899] + "…"
    return LintFinding(
        severity="HIGH",
        rule_id=f"agent.iam.v2.{rule}",
        message=message,
        location=location,
    )


def _statement_findings(
    statement: dict[str, Any],
    location: str,
    reference: AuthorizationReferenceV2,
    template_resources: dict[str, Any],
) -> list[LintFinding]:
    findings: list[LintFinding] = []
    unexpected_keys = sorted(
        str(key)
        for key in statement
        if key not in IDENTITY_STATEMENT_KEYS
    )
    if unexpected_keys:
        findings.append(
            _finding(
                "invalid_policy_element",
                f"unsupported identity-policy statement elements: {unexpected_keys}",
                location,
            )
        )
    if "NotAction" in statement or "NotResource" in statement:
        return [
            _finding(
                "unsupported_negative_operator",
                "NotAction/NotResource requires semantic proof and is not accepted",
                location,
            )
        ]
    effect = statement.get("Effect")
    if not isinstance(effect, str) or effect not in {"Allow", "Deny"}:
        findings.append(
            _finding(
                "invalid_effect",
                "statement Effect must be exactly Allow or Deny",
                location,
            )
        )
    if "Principal" in statement or "NotPrincipal" in statement:
        findings.append(
            _finding(
                "principal_in_identity_policy",
                "identity policies cannot contain Principal or NotPrincipal",
                location,
            )
        )
    raw_actions = _as_list(statement.get("Action", []))
    actions = [value for value in raw_actions if isinstance(value, str)]
    if len(actions) != len(raw_actions):
        findings.append(
            _finding(
                "invalid_action",
                "Action must be a string or a list of strings",
                location,
            )
        )
    if not actions:
        findings.append(
            _finding("missing_action", "statement has no valid Action", location)
        )
        return findings
    wildcard_actions = [action for action in actions if "*" in action]
    if wildcard_actions and effect != "Deny":
        findings.append(
            _finding(
                "wildcard_action",
                f"wildcard Allow action is not least privilege: {sorted(wildcard_actions)}",
                location,
            )
        )

    infos = []
    wildcard_info_groups: list[tuple[str, tuple[ActionInfo, ...]]] = []
    for action in actions:
        if "*" in action:
            if action == "*":
                wildcard_info_groups.append(
                    (action, reference.matching_actions(action))
                )
                continue
            service, separator, pattern = action.partition(":")
            if (
                not separator
                or not pattern
                or "*" in service
                or service.lower() not in reference.services
            ):
                findings.append(
                    _finding(
                        "invalid_action",
                        f"wildcard action has an invalid service or shape: {action}",
                        location,
                    )
                )
            else:
                wildcard_info_groups.append(
                    (action, reference.matching_actions(action))
                )
            continue
        info = reference.lookup(action)
        if info is None:
            findings.append(
                _finding(
                    "invalid_action",
                    f"action is absent from the pinned AWS reference: {action}",
                    location,
                )
            )
        else:
            infos.append(info)

    condition_entries, malformed_condition = _condition_entries(statement)
    if malformed_condition:
        findings.append(
            _finding(
                "malformed_condition",
                "Condition must map operators to condition-key objects",
                location,
            )
        )
    actual_condition_keys = {
        key.lower() for _, key, _ in condition_entries
    }
    for key, required in PAIRED_CONDITION_KEYS.items():
        missing = sorted(required - actual_condition_keys)
        if key in actual_condition_keys and missing:
            findings.append(
                _finding(
                    "missing_paired_condition_key",
                    f"condition key {key} requires paired keys {missing}",
                    location,
                )
            )
    supported_condition_keys = {
        key for info in infos for key in info.condition_keys
    }
    for operator, key, _value in sorted(
        condition_entries, key=lambda row: (row[0], row[1])
    ):
        valid_operator = _valid_condition_operator(operator)
        if not valid_operator:
            findings.append(
                _finding(
                    "invalid_condition_operator",
                    f"unsupported IAM condition operator: {operator}",
                    location,
                )
            )
        condition_types = set(reference.condition_types(key))
        condition_types.update(_global_condition_types(key))
        qualifier, base_operator, _ = _condition_operator_parts(operator)
        if (
            valid_operator
            and condition_types
            and not _operator_matches_types(operator, condition_types)
        ):
            findings.append(
                _finding(
                    "condition_type_mismatch",
                    (
                        f"operator {operator} is incompatible with condition "
                        f"key {key} of type {sorted(condition_types)}"
                    ),
                    location,
                )
            )
        if condition_types and not _condition_value_matches(
            key, condition_types, _value
        ):
            findings.append(
                _finding(
                    "invalid_condition_value",
                    (
                        f"condition value for {key} is incompatible with "
                        f"type {sorted(condition_types)}"
                    ),
                    location,
                )
            )
        if (
            valid_operator
            and base_operator != "null"
            and _condition_requires_set_qualifier(condition_types)
            and qualifier is None
        ):
            findings.append(
                _finding(
                    "missing_set_qualifier",
                    (
                        f"multivalued condition key {key} requires "
                        "ForAllValues or ForAnyValue"
                    ),
                    location,
                )
            )

        is_aws_global = key.lower().startswith(GLOBAL_CONDITION_PREFIX)
        globally_defined = bool(_global_condition_types(key))
        if is_aws_global and not globally_defined:
            findings.append(
                _finding(
                    "invalid_global_condition_key",
                    f"unknown AWS global condition key: {key}",
                    location,
                )
            )
            continue
        action_scoped_global = _is_action_scoped_global_condition(key)
        if globally_defined and not action_scoped_global:
            continue
        if infos and not _condition_key_supported(
            key, supported_condition_keys
        ):
            findings.append(
                _finding(
                    "invalid_condition_key",
                    f"condition key is unsupported by the statement actions: {key}",
                    location,
                )
            )
        for action_pattern, matched_infos in wildcard_info_groups:
            unsupported = [
                info.name
                for info in matched_infos
                if not _condition_key_supported(key, info.condition_keys)
            ]
            if unsupported:
                findings.append(
                    _finding(
                        "wildcard_condition_mismatch",
                        (
                            f"condition key {key} is not supported by every action "
                            f"matched by {action_pattern}; examples: "
                            f"{unsupported[:5]}"
                        ),
                        location,
                    )
                )

    resources_node = statement.get("Resource")
    if resources_node is None:
        findings.append(_finding("missing_resource", "statement has no Resource", location))
        return findings
    rendered_resources = [
        rendered
        for value in _as_list(resources_node)
        for rendered in _expand_resources(value)
    ]
    if not rendered_resources:
        findings.append(_finding("missing_resource", "statement has no Resource", location))
        return findings

    global_infos = [info for info in infos if info.global_only]
    scoped_infos = [info for info in infos if not info.global_only]
    if global_infos and scoped_infos:
        findings.append(
            _finding(
                "mixed_resource_support",
                "global-only and resource-scoped actions must be split into separate statements",
                location,
            )
        )

    resource_rows = [
        (resource, *_resource_scope(resource, reference, template_resources))
        for resource in rendered_resources
    ]
    for resource, scope, _ in resource_rows:
        if scope == "invalid":
            findings.append(
                _finding(
                    "invalid_resource",
                    f"resource does not match a pinned AWS ARN schema: {resource}",
                    location,
                )
            )
        elif scope == "unknown":
            findings.append(
                _finding(
                    "unresolved_resource",
                    f"resource scope cannot be proved statically: {resource}",
                    location,
                )
            )

    for info in scoped_infos:
        compatible = [
            (resource, scope)
            for resource, scope, matched_types in resource_rows
            if scope == "global"
            or any(
                (info.service, resource_type) in matched_types
                for resource_type in info.resource_types
            )
        ]
        if not compatible:
            findings.append(
                _finding(
                    "resource_action_mismatch",
                    f"no Resource is compatible with {info.name}",
                    location,
                )
            )
            continue
        if effect == "Deny":
            continue
        broad = [
            resource
            for resource, scope in compatible
            if scope in {"global", "type_all"}
        ]
        if broad:
            findings.append(
                _finding(
                    "overbroad_resource",
                    f"{info.name} is scoped over an entire resource type: {broad}",
                    location,
                )
            )

    if scoped_infos:
        for resource, scope, matched_types in resource_rows:
            if scope in {"invalid", "unknown", "global"}:
                continue
            if not any(
                any(
                    (info.service, resource_type) in matched_types
                    for resource_type in info.resource_types
                )
                for info in scoped_infos
            ):
                findings.append(
                    _finding(
                        "resource_action_mismatch",
                        f"Resource is incompatible with every statement action: {resource}",
                        location,
                    )
                )

    if global_infos and rendered_resources != ["*"]:
        findings.append(
            _finding(
                "global_action_without_star",
                "AWS global-only actions require Resource to be exactly '*'",
                location,
            )
        )
    return findings


def iam_findings_v2(
    template: dict[str, Any],
    *,
    reference: AuthorizationReferenceV2 | None = None,
) -> list[LintFinding]:
    """Return deterministic blocking IAM findings for a CFN template."""
    if not isinstance(template, dict):
        return [_finding("malformed_template", "template is not an object", "template")]
    resources = template.get("Resources")
    if not isinstance(resources, dict):
        return [_finding("malformed_template", "Resources is not an object", "Resources")]
    ref = reference or default_reference()
    findings: list[LintFinding] = []
    for policy in _iter_identity_policies(template):
        if not isinstance(policy.document, dict):
            findings.append(
                _finding(
                    "malformed_policy",
                    "PolicyDocument is missing or is not an object",
                    policy.location,
                )
            )
            continue
        if policy.document.get("Version") != "2012-10-17":
            findings.append(
                _finding(
                    "invalid_policy_version",
                    "identity PolicyDocument.Version must be '2012-10-17'",
                    policy.location,
                )
            )
        statements = policy.document.get("Statement")
        if isinstance(statements, dict):
            statements = [statements]
        if not isinstance(statements, list) or not statements:
            findings.append(
                _finding(
                    "malformed_policy",
                    "PolicyDocument.Statement must be a non-empty list or object",
                    policy.location,
                )
            )
            continue
        seen_sids: set[str] = set()
        for index, statement in enumerate(statements):
            location = f"{policy.location}.Statement[{index}]"
            if not isinstance(statement, dict):
                findings.append(
                    _finding("malformed_statement", "statement is not an object", location)
                )
                continue
            sid = statement.get("Sid")
            if sid is not None:
                if not isinstance(sid, str) or VALID_SID.fullmatch(sid) is None:
                    findings.append(
                        _finding(
                            "invalid_sid",
                            "statement Sid must contain only ASCII letters and digits",
                            location,
                        )
                    )
                elif sid in seen_sids:
                    findings.append(
                        _finding(
                            "duplicate_sid",
                            f"statement Sid must be unique within a policy: {sid}",
                            location,
                        )
                    )
                else:
                    seen_sids.add(sid)
            findings.extend(
                _statement_findings(statement, location, ref, resources)
            )
    return findings


def finding_signature(findings: Iterable[LintFinding]) -> tuple[tuple[str, str, str], ...]:
    """Stable signature used by determinism and replay tests."""
    return tuple(
        sorted((finding.rule_id, finding.location or "", finding.message) for finding in findings)
    )

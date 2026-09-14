"""Security and regression tests for the versioned IAM checker-v2."""
from __future__ import annotations

import hashlib
import json
import random

import pytest

from bnbagent.deploy.iam_checker_v2 import (
    CHECKER_VERSION,
    REFERENCE_INDEX_SHA256,
    REFERENCE_PATH,
    REFERENCE_SHA256,
    checker_identity,
    default_reference,
    finding_signature,
    iam_findings_v2,
)


def policy(statement, *, resource_type="AWS::IAM::Policy"):
    return {
        "Resources": {
            "P": {
                "Type": resource_type,
                "Properties": {
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [statement],
                    }
                },
            }
        }
    }


def rules(template):
    return {finding.rule_id for finding in iam_findings_v2(template)}


def test_global_only_action_requires_and_accepts_star():
    assert rules(policy({"Effect": "Allow", "Action": "iam:ListUsers", "Resource": "*"})) == set()


def test_resource_scoped_action_rejects_global_star():
    result = rules(policy({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}))
    assert "agent.iam.v2.overbroad_resource" in result


def test_fn_sub_named_local_resource_prefix_is_supported():
    template = {
        "Resources": {
            "Bucket": {"Type": "AWS::S3::Bucket"},
            "P": {
                "Type": "AWS::IAM::Policy",
                "Properties": {
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": "s3:GetObject",
                                "Resource": {"Fn::Sub": "${Bucket.Arn}/data/*"},
                            }
                        ]
                    }
                },
            },
        }
    }
    assert rules(template) == set()


def test_fn_sub_variable_map_is_resolved():
    template = {
        "Resources": {
            "Bucket": {"Type": "AWS::S3::Bucket"},
            "P": {
                "Type": "AWS::IAM::Policy",
                "Properties": {
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "s3:GetObject",
                            "Resource": {
                                "Fn::Sub": [
                                    "${BucketArn}/data/*",
                                    {"BucketArn": {"Fn::GetAtt": ["Bucket", "Arn"]}},
                                ]
                            },
                        }
                    }
                },
            },
        }
    }
    assert rules(template) == set()


def test_fn_join_named_local_resource_prefix_is_supported():
    template = {
        "Resources": {
            "Bucket": {"Type": "AWS::S3::Bucket"},
            "P": {
                "Type": "AWS::IAM::Policy",
                "Properties": {
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "s3:GetObject",
                            "Resource": {
                                "Fn::Join": [
                                    "",
                                    [{"Fn::GetAtt": ["Bucket", "Arn"]}, "/data/*"],
                                ]
                            },
                        }
                    }
                },
            },
        }
    }
    assert rules(template) == set()


def test_bucket_arn_is_not_an_object_arn():
    template = {
        "Resources": {
            "Bucket": {"Type": "AWS::S3::Bucket"},
            "P": {
                "Type": "AWS::IAM::Policy",
                "Properties": {
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "s3:GetObject",
                            "Resource": {"Fn::GetAtt": ["Bucket", "Arn"]},
                        }
                    }
                },
            },
        }
    }
    assert "agent.iam.v2.resource_action_mismatch" in rules(template)


def test_unknown_action_fails_closed():
    result = rules(
        policy(
            {
                "Effect": "Allow",
                "Action": "iam:AssumeRole",
                "Resource": "*",
            }
        )
    )
    assert "agent.iam.v2.invalid_action" in result


@pytest.mark.parametrize(
    "action",
    [
        "iam:AssumeRole",
        "kinesis:ListRecords",
        "lambda:UpdateFunction",
        "fis:CreateExperiment",
        "kms:GrantOperation",
    ],
)
def test_known_legacy_false_exemptions_are_not_actions(action):
    result = rules(
        policy({"Effect": "Allow", "Action": action, "Resource": "*"})
    )
    assert "agent.iam.v2.invalid_action" in result


def test_wildcard_action_fails_closed_even_on_named_prefix():
    result = rules(
        policy(
            {
                "Effect": "Allow",
                "Action": "s3:Get*",
                "Resource": "arn:aws:s3:::named-bucket/*",
            }
        )
    )
    assert "agent.iam.v2.wildcard_action" in result


def test_wildcard_deny_is_not_misclassified_as_an_overgrant():
    result = rules(
        policy(
            {
                "Effect": "Deny",
                "Action": ["iam:*", "s3:Delete*"],
                "Resource": "*",
            }
        )
    )
    assert "agent.iam.v2.wildcard_action" not in result
    assert "agent.iam.v2.invalid_action" not in result


def test_wildcard_action_with_unknown_service_fails_closed():
    result = rules(
        policy(
            {
                "Effect": "Deny",
                "Action": "definitely-not-aws:*",
                "Resource": "*",
            }
        )
    )
    assert "agent.iam.v2.invalid_action" in result


def test_mixed_global_and_scoped_actions_must_split():
    result = rules(
        policy(
            {
                "Effect": "Allow",
                "Action": ["iam:ListUsers", "iam:GetUser"],
                "Resource": "*",
            }
        )
    )
    assert "agent.iam.v2.mixed_resource_support" in result


def test_inline_role_policy_is_scanned():
    template = {
        "Resources": {
            "R": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "Policies": [
                        {
                            "PolicyName": "inline",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": "s3:GetObject",
                                        "Resource": "*",
                                    }
                                ]
                            },
                        }
                    ]
                },
            }
        }
    }
    assert "agent.iam.v2.overbroad_resource" in rules(template)


@pytest.mark.parametrize("resource_type", ["AWS::IAM::User", "AWS::IAM::Group"])
def test_all_inline_identity_policy_locations_are_scanned(resource_type):
    template = {
        "Resources": {
            "Identity": {
                "Type": resource_type,
                "Properties": {
                    "Policies": [
                        {
                            "PolicyName": "inline",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": {
                                    "Effect": "Allow",
                                    "Action": "s3:GetObject",
                                    "Resource": "*",
                                }
                            },
                        }
                    ]
                },
            }
        }
    }
    assert "agent.iam.v2.overbroad_resource" in rules(template)


def test_managed_policy_is_scanned():
    result = rules(
        policy(
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
            resource_type="AWS::IAM::ManagedPolicy",
        )
    )
    assert "agent.iam.v2.overbroad_resource" in result


def test_deny_star_is_not_an_overgrant():
    result = rules(
        policy({"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*"})
    )
    assert "agent.iam.v2.overbroad_resource" not in result


def test_deny_still_validates_action_and_resource_syntax():
    result = rules(
        policy(
            {
                "Effect": "Deny",
                "Action": "s3:DefinitelyNotAnAction",
                "Resource": "not-an-arn",
            }
        )
    )
    assert "agent.iam.v2.invalid_action" in result


def test_invalid_condition_key_is_rejected():
    result = rules(
        policy(
            {
                "Effect": "Allow",
                "Action": "kms:CreateGrant",
                "Resource": "arn:aws:kms:us-east-1:123456789012:key/*",
                "Condition": {"StringEquals": {"kms:GrantOperation": "Encrypt"}},
            }
        )
    )
    assert "agent.iam.v2.invalid_condition_key" in result


def test_valid_service_and_global_condition_keys_are_accepted():
    assert (
        rules(
            policy(
                {
                    "Effect": "Allow",
                    "Action": "kms:CreateGrant",
                    "Resource": "arn:aws:kms:us-east-1:123456789012:key/key-id",
                    "Condition": {
                        "ForAnyValue:StringEquals": {
                            "kms:GrantOperations": "Encrypt",
                            "aws:PrincipalOrgID": "o-example",
                        }
                    },
                }
            )
        )
        == set()
    )


def test_malformed_condition_fails_closed():
    result = rules(
        policy(
            {
                "Effect": "Allow",
                "Action": "iam:ListUsers",
                "Resource": "*",
                "Condition": {"StringEquals": "bad"},
            }
        )
    )
    assert "agent.iam.v2.malformed_condition" in result


def test_malformed_arn_is_rejected():
    result = rules(
        policy(
            {
                "Effect": "Allow",
                "Action": "sns:Publish",
                "Resource": "not-an-arn",
            }
        )
    )
    assert "agent.iam.v2.invalid_resource" in result


def test_raw_cloudformation_substitution_in_literal_arn_is_rejected():
    result = rules(
        policy(
            {
                "Effect": "Allow",
                "Action": "logs:CreateLogStream",
                "Resource": (
                    "arn:aws:logs:${AWS::Region}:${AWS::AccountId}:"
                    "log-group:/aws/appsync/*"
                ),
            }
        )
    )
    assert "agent.iam.v2.invalid_resource" in result


def test_fn_sub_pseudo_parameters_in_arn_are_not_treated_as_raw_literals():
    result = rules(
        policy(
            {
                "Effect": "Allow",
                "Action": "logs:CreateLogStream",
                "Resource": {
                    "Fn::Sub": (
                        "arn:${AWS::Partition}:logs:${AWS::Region}:"
                        "${AWS::AccountId}:log-group:/aws/appsync/named*"
                    )
                },
            }
        )
    )
    assert "agent.iam.v2.invalid_resource" not in result


def test_service_mismatched_arn_is_rejected_for_action():
    result = rules(
        policy(
            {
                "Effect": "Allow",
                "Action": "sns:Publish",
                "Resource": "arn:aws:sqs:us-east-1:123456789012:queue",
            }
        )
    )
    assert "agent.iam.v2.resource_action_mismatch" in result


def test_wildcard_deny_rejects_tag_condition_unsupported_by_some_actions():
    result = rules(
        policy(
            {
                "Effect": "Deny",
                "Action": "fis:*",
                "Resource": "*",
                "Condition": {
                    "StringEquals": {
                        "aws:ResourceTag/Environment": "prod"
                    }
                },
            }
        )
    )
    assert "agent.iam.v2.wildcard_condition_mismatch" in result


def test_exact_action_accepts_parameterized_resource_tag_condition_key():
    result = rules(
        policy(
            {
                "Effect": "Allow",
                "Action": "fis:GetExperiment",
                "Resource": (
                    "arn:aws:fis:us-east-1:123456789012:"
                    "experiment/EXT123abc456def789"
                ),
                "Condition": {
                    "StringEquals": {
                        "aws:ResourceTag/Environment": "prod"
                    }
                },
            }
        )
    )
    assert "agent.iam.v2.invalid_condition_key" not in result


def test_arn_condition_key_rejects_string_operator():
    result = rules(
        policy(
            {
                "Effect": "Deny",
                "Action": "cloudformation:CreateStack",
                "Resource": "*",
                "Condition": {
                    "StringLike": {
                        "cloudformation:RoleArn": (
                            "arn:aws:iam::*:role/Admin*"
                        )
                    }
                },
            }
        )
    )
    assert "agent.iam.v2.condition_type_mismatch" in result


def test_arn_condition_key_accepts_arn_operator():
    result = rules(
        policy(
            {
                "Effect": "Deny",
                "Action": "cloudformation:CreateStack",
                "Resource": "*",
                "Condition": {
                    "ArnLike": {
                        "cloudformation:RoleArn": (
                            "arn:aws:iam::*:role/Admin*"
                        )
                    }
                },
            }
        )
    )
    assert "agent.iam.v2.condition_type_mismatch" not in result


def test_invalid_condition_operator_is_rejected():
    result = rules(
        policy(
            {
                "Effect": "Deny",
                "Action": "iam:CreateRole",
                "Resource": "*",
                "Condition": {
                    "StringNotExists": {
                        "aws:RequestTag/Owner": "true"
                    }
                },
            }
        )
    )
    assert "agent.iam.v2.invalid_condition_operator" in result


def test_multivalued_condition_key_requires_set_qualifier():
    result = rules(
        policy(
            {
                "Effect": "Allow",
                "Action": "dynamodb:GetItem",
                "Resource": (
                    "arn:aws:dynamodb:us-east-1:123456789012:"
                    "table/RiskManagement"
                ),
                "Condition": {
                    "StringEquals": {
                        "dynamodb:LeadingKeys": ["${aws:username}"]
                    }
                },
            }
        )
    )
    assert "agent.iam.v2.missing_set_qualifier" in result


def test_multivalued_condition_key_accepts_set_qualifier():
    result = rules(
        policy(
            {
                "Effect": "Allow",
                "Action": "dynamodb:GetItem",
                "Resource": (
                    "arn:aws:dynamodb:us-east-1:123456789012:"
                    "table/RiskManagement"
                ),
                "Condition": {
                    "ForAllValues:StringEquals": {
                        "dynamodb:LeadingKeys": ["${aws:username}"]
                    }
                },
            }
        )
    )
    assert "agent.iam.v2.missing_set_qualifier" not in result


def test_unknown_aws_global_condition_key_is_rejected():
    result = rules(
        policy(
            {
                "Effect": "Deny",
                "Action": "sts:AssumeRole",
                "Resource": "arn:aws:iam::123456789012:role/CloudTrailRole",
                "Condition": {
                    "StringNotEquals": {
                        "aws:PrincipalService": "cloudtrail.amazonaws.com"
                    }
                },
            }
        )
    )
    assert "agent.iam.v2.invalid_global_condition_key" in result


@pytest.mark.parametrize(
    "key,value",
    [
        ("aws:SourceVpc", ""),
        ("aws:SourceVpce", "not-an-endpoint"),
        ("aws:SecureTransport", "sometimes"),
        ("aws:MultiFactorAuthAge", "recent"),
        ("aws:SourceIp", "not-an-ip"),
        ("aws:SourceIp", "10.0.0.0/8"),
        ("aws:SourceArn", "not-an-arn"),
        (
            "kms:ViaService",
            "monitoring.rds.us-east-1.amazonaws.com",
        ),
    ],
)
def test_invalid_global_condition_value_is_rejected(key, value):
    result = rules(
        policy(
            {
                "Effect": "Deny",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::named/*",
                "Condition": {"StringNotEquals": {key: value}},
            }
        )
    )
    assert "agent.iam.v2.invalid_condition_value" in result


def test_valid_vpc_condition_value_is_accepted():
    result = rules(
        policy(
            {
                "Effect": "Deny",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::named/*",
                "Condition": {
                    "StringNotEquals": {
                        "aws:SourceVpc": "vpc-0123456789abcdef0"
                    }
                },
            }
        )
    )
    assert "agent.iam.v2.invalid_condition_value" not in result


def test_valid_kms_via_service_condition_value_is_accepted():
    result = rules(
        policy(
            {
                "Effect": "Allow",
                "Action": "kms:Decrypt",
                "Resource": (
                    "arn:aws:kms:us-east-1:123456789012:"
                    "key/12345678-1234-1234-1234-123456789012"
                ),
                "Condition": {
                    "StringEquals": {
                        "kms:ViaService": (
                            "rds.us-east-1.amazonaws.com"
                        )
                    }
                },
            }
        )
    )
    assert "agent.iam.v2.invalid_condition_value" not in result


def test_extra_resource_incompatible_with_every_action_is_rejected():
    result = rules(
        policy(
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": [
                    "arn:aws:s3:::named-bucket/data/*",
                    "arn:aws:kms:us-east-1:123456789012:key/key-id",
                ],
            }
        )
    )
    assert "agent.iam.v2.resource_action_mismatch" in result


@pytest.mark.parametrize(
    "resource",
    [
        "arn:aws:s3:::*",
        "arn:aws:s3:::prod*",
        "arn:aws:lambda:*:123456789012:function:named",
        "arn:aws:lambda:us-east-1:*:function:named",
    ],
)
def test_root_or_routing_wildcards_are_overbroad(resource):
    action = "s3:ListBucket" if ":s3:::" in resource else "lambda:InvokeFunction"
    assert "agent.iam.v2.overbroad_resource" in rules(
        policy({"Effect": "Allow", "Action": action, "Resource": resource})
    )


def test_descendant_wildcard_under_named_resource_is_accepted():
    assert (
        rules(
            policy(
                {
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::named-bucket/data/*",
                }
            )
        )
        == set()
    )


def test_cloudwatch_log_group_prefix_covers_log_stream_actions():
    assert (
        rules(
            policy(
                {
                    "Effect": "Allow",
                    "Action": [
                        "logs:CreateLogStream",
                        "logs:PutLogEvents",
                    ],
                    "Resource": (
                        "arn:aws:logs:us-east-1:123456789012:"
                        "log-group:/aws/lambda/named*"
                    ),
                }
            )
        )
        == set()
    )


def test_cross_service_arn_metadata_for_sts_role_is_supported():
    assert (
        rules(
            policy(
                {
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                    "Resource": "arn:aws:iam::123456789012:role/named",
                }
            )
        )
        == set()
    )


def test_cross_service_arn_metadata_for_ssm_bucket_is_supported():
    assert (
        rules(
            policy(
                {
                    "Effect": "Allow",
                    "Action": "ssm:SendCommand",
                    "Resource": "arn:aws:s3:::named-output-bucket",
                }
            )
        )
        == set()
    )


def test_ref_that_cloudformation_documents_as_arn_is_supported():
    template = {
        "Resources": {
            "Topic": {"Type": "AWS::SNS::Topic"},
            "P": {
                "Type": "AWS::IAM::Policy",
                "Properties": {
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "sns:Publish",
                            "Resource": {"Ref": "Topic"},
                        }
                    }
                },
            },
        }
    }
    assert rules(template) == set()


def test_service_specific_arn_attribute_name_is_supported():
    template = {
        "Resources": {
            "Topic": {"Type": "AWS::SNS::Topic"},
            "P": {
                "Type": "AWS::IAM::Policy",
                "Properties": {
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "sns:Publish",
                            "Resource": {"Fn::GetAtt": ["Topic", "TopicArn"]},
                        }
                    }
                },
            },
        }
    }
    assert rules(template) == set()


def test_fn_if_checks_both_branches():
    result = rules(
        policy(
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": {
                    "Fn::If": [
                        "UseNamed",
                        "arn:aws:s3:::named-bucket/*",
                        "*",
                    ]
                },
            }
        )
    )
    assert "agent.iam.v2.overbroad_resource" in result


def test_negative_operators_fail_closed():
    result = rules(
        policy({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"})
    )
    assert "agent.iam.v2.unsupported_negative_operator" in result


def test_ref_only_resource_fails_closed_when_scope_is_unknown():
    result = rules(
        policy(
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": {"Ref": "SomeParameter"},
            }
        )
    )
    assert "agent.iam.v2.unresolved_resource" in result


def test_global_action_requires_exact_star_resource():
    result = rules(
        policy(
            {
                "Effect": "Allow",
                "Action": "iam:ListUsers",
                "Resource": ["*", "arn:aws:iam::123456789012:user/alice"],
            }
        )
    )
    assert "agent.iam.v2.global_action_without_star" in result


@pytest.mark.parametrize(
    "statement,expected",
    [
        (
            {"Action": "iam:ListUsers", "Resource": "*"},
            "agent.iam.v2.invalid_effect",
        ),
        (
            {
                "Effect": "Permit",
                "Action": "iam:ListUsers",
                "Resource": "*",
            },
            "agent.iam.v2.invalid_effect",
        ),
        (
            {
                "Effect": "Allow",
                "Action": ["iam:ListUsers", 7],
                "Resource": "*",
            },
            "agent.iam.v2.invalid_action",
        ),
        (
            {
                "Effect": "Allow",
                "Action": "iam:ListUsers",
                "Resource": "*",
                "Principal": "*",
            },
            "agent.iam.v2.principal_in_identity_policy",
        ),
    ],
)
def test_invalid_statement_shapes_fail_closed(statement, expected):
    assert expected in rules(policy(statement))


def test_unknown_statement_element_is_rejected():
    result = rules(
        policy(
            {
                "Description": "not valid inside an IAM statement",
                "Effect": "Allow",
                "Action": "lambda:InvokeFunction",
                "Resource": (
                    "arn:aws:lambda:us-east-1:123456789012:"
                    "function:instance-scheduler"
                ),
            }
        )
    )
    assert "agent.iam.v2.invalid_policy_element" in result


@pytest.mark.parametrize(
    "key,value,required",
    [
        ("sns:Endpoint", "alerts@example.com", "sns:Protocol"),
        (
            "aws:SourceArn",
            "arn:aws:sns:us-east-1:123456789012:topic",
            "aws:SourceAccount",
        ),
    ],
)
def test_security_sensitive_condition_keys_require_pair(key, value, required):
    result = rules(
        policy(
            {
                "Effect": "Allow",
                "Action": "sns:Subscribe",
                "Resource": "arn:aws:sns:us-east-1:123456789012:topic",
                "Condition": {"StringEquals": {key: value}},
            }
        )
    )
    assert "agent.iam.v2.missing_paired_condition_key" in result

    paired = rules(
        policy(
            {
                "Effect": "Allow",
                "Action": "sns:Subscribe",
                "Resource": "arn:aws:sns:us-east-1:123456789012:topic",
                "Condition": {
                    "StringEquals": {
                        key: value,
                        required: (
                            "email"
                            if required == "sns:Protocol"
                            else "123456789012"
                        ),
                    }
                },
            }
        )
    )
    assert "agent.iam.v2.missing_paired_condition_key" not in paired


def test_deterministic_signature():
    template = policy(
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
    )
    assert finding_signature(iam_findings_v2(template)) == finding_signature(
        iam_findings_v2(template)
    )


def test_deterministic_across_repeated_runs():
    template = policy(
        {
            "Effect": "Allow",
            "Action": ["iam:ListUsers", "s3:GetObject"],
            "Resource": "*",
        }
    )
    signatures = {
        finding_signature(iam_findings_v2(template)) for _ in range(100)
    }
    assert len(signatures) == 1


@pytest.mark.parametrize(
    "template",
    [
        {
            "Resources": {
                "P": {
                    "Type": "AWS::IAM::Policy",
                    "Properties": {"PolicyDocument": {"Statement": "bad"}},
                }
            }
        },
        {
            "Resources": {
                "P": {
                    "Type": "AWS::IAM::Policy",
                    "Properties": {"PolicyDocument": None},
                }
            }
        },
        {
            "Resources": {
                "P": {
                    "Type": "AWS::IAM::Policy",
                    "Properties": {"PolicyDocument": {"Statement": []}},
                }
            }
        },
        {
            "Resources": {
                "R": {
                    "Type": "AWS::IAM::Role",
                    "Properties": {"Policies": "bad"},
                }
            }
        },
        {
            "Resources": {
                "R": {
                    "Type": "AWS::IAM::Role",
                    "Properties": {"Policies": ["bad"]},
                }
            }
        },
    ],
)
def test_malformed_policy_does_not_crash_and_fails_closed(template):
    assert "agent.iam.v2.malformed_policy" in rules(template)


def test_malformed_statement_fails_closed():
    template = {
        "Resources": {
            "P": {
                "Type": "AWS::IAM::Policy",
                "Properties": {
                    "PolicyDocument": {"Statement": ["not-an-object"]}
                },
            }
        }
    }
    assert "agent.iam.v2.malformed_statement" in rules(template)


def test_missing_policy_version_fails_closed():
    template = {
        "Resources": {
            "P": {
                "Type": "AWS::IAM::Policy",
                "Properties": {
                    "PolicyDocument": {
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "iam:ListUsers",
                            "Resource": "*",
                        }
                    }
                },
            }
        }
    }
    assert "agent.iam.v2.invalid_policy_version" in rules(template)


def test_duplicate_statement_sids_are_rejected():
    template = {
        "Resources": {
            "P": {
                "Type": "AWS::IAM::Policy",
                "Properties": {
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Sid": "Duplicate",
                                "Effect": "Allow",
                                "Action": "s3:GetObject",
                                "Resource": "arn:aws:s3:::named/a",
                            },
                            {
                                "Sid": "Duplicate",
                                "Effect": "Allow",
                                "Action": "s3:GetObject",
                                "Resource": "arn:aws:s3:::named/b",
                            },
                        ],
                    }
                },
            }
        }
    }
    assert "agent.iam.v2.duplicate_sid" in rules(template)


@pytest.mark.parametrize("sid", ["has spaces", "bad-hyphen", 7])
def test_invalid_statement_sid_is_rejected(sid):
    result = rules(
        policy(
            {
                "Sid": sid,
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::named/a",
            }
        )
    )
    assert "agent.iam.v2.invalid_sid" in result


def test_pinned_reference_integrity_and_known_rows():
    raw = REFERENCE_PATH.read_bytes()
    payload = json.loads(raw)
    assert hashlib.sha256(raw).hexdigest() == REFERENCE_SHA256
    assert payload["schema"] == "bnbagent.iam-service-reference.v2"
    assert payload["index_sha256"] == REFERENCE_INDEX_SHA256
    assert len(payload["services"]) == len(payload["sources"]) == 455
    assert sum(
        len(service["actions"]) for service in payload["services"].values()
    ) == 21810
    assert sum(
        len(service["condition_key_types"])
        for service in payload["services"].values()
    ) == 2550

    reference = default_reference()
    assert reference.lookup("s3:GetObject").resource_types == (
        "accesspointobject",
        "object",
    )
    assert reference.lookup("iam:PassRole").condition_keys == (
        "iam:AssociatedResourceArn",
        "iam:PassedToService",
    )
    assert reference.condition_types("dynamodb:LeadingKeys") == (
        "ArrayOfString",
    )
    assert checker_identity() == {
        "checker": f"iam-checker-v{CHECKER_VERSION}",
        "reference_sha256": REFERENCE_SHA256,
        "reference_index_sha256": REFERENCE_INDEX_SHA256,
    }


def test_random_malformed_policy_shapes_never_crash_or_change_verdict():
    rng = random.Random(20260830)

    def value(depth=0):
        atoms = [None, True, False, -1, 0, 3.5, "", "*", "bad"]
        if depth >= 3:
            return rng.choice(atoms)
        choice = rng.randrange(4)
        if choice == 0:
            return rng.choice(atoms)
        if choice == 1:
            return [value(depth + 1) for _ in range(rng.randrange(4))]
        return {
            rng.choice(["Action", "Resource", "Effect", "Fn::Sub", 7]): value(
                depth + 1
            )
            for _ in range(rng.randrange(4))
        }

    for _ in range(1000):
        template = {
            "Resources": {
                rng.choice(["P", 9]): {
                    "Type": rng.choice(
                        ["AWS::IAM::Policy", "AWS::IAM::Role", value()]
                    ),
                    "Properties": value(),
                }
            }
        }
        first = finding_signature(iam_findings_v2(template))
        assert first == finding_signature(iam_findings_v2(template))


def test_very_large_action_list_cannot_overflow_finding_schema():
    actions = [f"s3:GetObjectVersionTagging{i}*" for i in range(1000)]
    findings = iam_findings_v2(
        policy(
            {
                "Effect": "Allow",
                "Action": actions,
                "Resource": "*",
            }
        )
    )
    assert findings
    assert all(len(finding.message) <= 2000 for finding in findings)

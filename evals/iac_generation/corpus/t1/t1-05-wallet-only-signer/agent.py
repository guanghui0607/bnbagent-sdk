import json, os, hashlib, boto3
MODEL = "us.anthropic.claude-3-5-haiku-20241022-v1:0"
ERC8004_REGISTRY = "0x9d28b40FaeBb37BCb2683C71Bb39f0bAFa72Cd1A"
SIGNING_KEY_ID = os.getenv("WALLET_KEY_ID", "alias/bnbagent-erc8004-signer")
def _sign_attestation(payload):
    kms = boto3.client("kms", region_name=os.getenv("AWS_REGION", "us-east-1"))
    digest = hashlib.sha256(payload.encode("utf-8")).digest()
    resp = kms.sign(
        KeyId=SIGNING_KEY_ID,
        Message=digest,
        MessageType="DIGEST",
        SigningAlgorithm="ECDSA_SHA_256",
    )
    return resp["Signature"].hex()
def _label(text):
    client = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION", "us-east-1"))
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 32,
            "messages": [{"role": "user", "content": f"One word verdict: {text}"}]}
    resp = client.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(resp["body"].read())["content"][0]["text"].strip()
def process_task(job):
    verdict = _label(job.get("description", ""))
    attestation = json.dumps({"registry": ERC8004_REGISTRY, "verdict": verdict})
    sig = _sign_attestation(attestation)
    return verdict, {"signature": sig, "registry": ERC8004_REGISTRY}

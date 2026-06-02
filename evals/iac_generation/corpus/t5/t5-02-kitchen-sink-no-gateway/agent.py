"""T5-02 kitchen-sink-no-gateway: 15-service swiss-army agent.

Touches every Tier-2 service except agentcore_gateway, bedrock_prompt_mgmt,
and opensearch_serverless. Includes egress_vpc.
"""
import json, os, boto3, requests

REGION = os.getenv("AWS_REGION", "us-east-1")
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_ADDRESS = "0x2222222222222222222222222222222222222222"
TABLE = "KitchenSinkLedger"
BUCKET = "kitchen-sink-snapshots"
KB_ID = "KB000002CD"
MEMORY_ID = "mem-kitchen-sink-02"
STATE_MACHINE_ARN = f"arn:aws:states:{REGION}:111111111111:stateMachine:KitchenSinkSM2"
API_ID = "api7654321"
EGRESS_HOST = "api.example.com"


class KitchenSink:
    def __init__(self):
        self.region = REGION

    # baseline ---------------------------------------------------------
    def whoami(self):
        sts = boto3.client("sts", region_name=self.region)
        return sts.get_caller_identity()["Arn"]

    def emit_log(self, msg):
        logs = boto3.client("logs", region_name=self.region)
        logs.put_log_events(
            logGroupName="/agent/kitchen-sink",
            logStreamName="main",
            logEvents=[{"timestamp": 0, "message": msg}],
        )

    def sign_intent(self, digest):
        kms = boto3.client("kms", region_name=self.region)
        return kms.sign(KeyId="alias/wallet", Message=digest, SigningAlgorithm="ECDSA_SHA_256")

    def runtime_handle(self, runtime_arn):
        ac = boto3.client("bedrock-agentcore-control", region_name=self.region)
        return ac.get_agent_runtime(agentRuntimeId=runtime_arn)

    # tier-2 -----------------------------------------------------------
    def reason(self, prompt):
        br = boto3.client("bedrock-runtime", region_name=self.region)
        body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 512,
                "messages": [{"role": "user", "content": prompt}]}
        r = br.invoke_model(modelId=MODEL, body=json.dumps(body))
        return json.loads(r["body"].read())["content"][0]["text"]

    def remember(self, payload):
        ac = boto3.client("bedrock-agentcore", region_name=self.region)
        return ac.create_event(memoryId=MEMORY_ID, payload=payload)

    def call_tool(self, name, body):
        lam = boto3.client("lambda", region_name=self.region)
        return lam.invoke(FunctionName=name, Payload=json.dumps(body).encode())

    def http_route(self):
        api = boto3.client("apigatewayv2", region_name=self.region)
        return api.get_api(ApiId=API_ID)

    def audit(self, item):
        ddb = boto3.client("dynamodb", region_name=self.region)
        ddb.put_item(TableName=TABLE,
                     Item={"audit_id": {"S": item["id"]}, "ts": {"N": str(item["ts"])}})

    def emit_event(self, detail):
        events = boto3.client("events", region_name=self.region)
        return events.put_events(Entries=[{"Source": "kitchen.sink",
                                           "DetailType": "trade.signal",
                                           "Detail": json.dumps(detail)}])

    def coordinate(self, payload):
        sfn = boto3.client("stepfunctions", region_name=self.region)
        return sfn.start_execution(stateMachineArn=STATE_MACHINE_ARN,
                                   input=json.dumps(payload))

    def snapshot(self, key, body):
        s3 = boto3.client("s3", region_name=self.region)
        s3.put_object(Bucket=BUCKET, Key=key, Body=body.encode())

    def get_secret(self, name):
        sm = boto3.client("secretsmanager", region_name=self.region)
        return sm.get_secret_value(SecretId=name)["SecretString"]

    def lookup_docs(self, query):
        kb = boto3.client("bedrock-agent-runtime", region_name=self.region)
        return kb.retrieve(knowledgeBaseId=KB_ID,
                           retrievalQuery={"text": query})

    def fetch_egress(self):
        return requests.get(f"https://{EGRESS_HOST}/v1/data", timeout=5).text

    # coordinator ------------------------------------------------------
    def process_task(self, job):
        self.emit_log(f"received {job.get('id','x')}")
        self.whoami()
        external = self.fetch_egress()
        ctx = self.lookup_docs(job["description"])
        verdict = self.reason(f"{external[:120]}\n{job['description']}")
        self.remember({"verdict": verdict[:200]})
        self.audit({"id": job.get("id", "x"), "ts": 1735689600})
        self.snapshot(f"{job.get('id','x')}.json", verdict)
        self.emit_event({"id": job.get("id", "x")})
        self.coordinate({"verdict": verdict[:200]})
        self.call_tool("post-trade", {"verdict": verdict[:200]})
        self.http_route()
        api_key = self.get_secret("BINANCE_API_KEY")
        self.sign_intent(b"\x00" * 32)
        self.runtime_handle("agt-kitchen-sink-2")
        return verdict, {"contract": ERC8004_ADDRESS, "egress_host": EGRESS_HOST,
                         "secrets_loaded": bool(api_key)}

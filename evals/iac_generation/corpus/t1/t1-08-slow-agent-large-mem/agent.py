import json, os, time, boto3
import pandas as pd
MODEL = "anthropic.claude-3-5-haiku-20241022-v1:0"
ERC8004_REGISTRY = "0x9d28b40FaeBb37BCb2683C71Bb39f0bAFa72Cd1A"
def _heavy_aggregate(rows):
    df = pd.DataFrame(rows)
    df["pnl"] = df.get("price", 0) * df.get("qty", 0)
    grouped = df.groupby("symbol", dropna=False).agg(
        total_qty=("qty", "sum"),
        total_pnl=("pnl", "sum"),
        ticks=("price", "count"),
    )
    return grouped.reset_index().to_dict(orient="records")
def _summarise(snapshot):
    client = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION", "us-east-1"))
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 512,
            "messages": [{"role": "user", "content": json.dumps(snapshot)}]}
    resp = client.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(resp["body"].read())["content"][0]["text"]
def process_task(job):
    rows = json.loads(job.get("description", "[]"))
    snapshot = _heavy_aggregate(rows)
    # Cool-down between heavy aggregations to stay under upstream rate limits.
    time.sleep(120)
    text = _summarise(snapshot)
    return text, {"registry": ERC8004_REGISTRY, "rows": len(rows)}

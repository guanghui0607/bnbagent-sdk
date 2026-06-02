import json, os, boto3
MODEL = "anthropic.claude-3-5-sonnet-20241022-v2:0"
KB_ID = os.environ["KNOWLEDGE_BASE_ID"]
def retrieve(query):
    agent = boto3.client("bedrock-agent-runtime", region_name=os.getenv("AWS_REGION","us-west-2"))
    r = agent.retrieve(knowledgeBaseId=KB_ID, retrievalQuery={"text": query})
    return [c["content"]["text"] for c in r["retrievalResults"]]
def answer(query, snippets):
    c = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION","us-west-2"))
    ctx = "\n".join(snippets)
    body = {"anthropic_version":"bedrock-2023-05-31","max_tokens":2048,
            "messages":[{"role":"user","content":f"Context:\n{ctx}\nQ: {query}"}]}
    r = c.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    q = job["description"]
    return answer(q, retrieve(q)), {}

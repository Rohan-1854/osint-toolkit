from flask import Flask, Response, stream_with_context
import time, json

app = Flask(__name__)

@app.route("/test-sse")
def test_sse():
    def gen():
        for i in range(5):
            yield f"data: {json.dumps({'step': i, 'msg': f'Step {i} done'})}\n\n"
            time.sleep(0.5)
        yield f"event: complete\ndata: {{}}\n\n"
    return Response(
        stream_with_context(gen()),
        mimetype="text/event-stream",
        headers={"Cache-Control":"no-cache","X-Accel-Buffering":"no","Connection":"keep-alive"}
    )

if __name__ == "__main__":
    app.run(debug=False, port=5001, threaded=True, use_reloader=False)

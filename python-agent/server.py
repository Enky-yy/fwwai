"""Unix domain socket server bridging Rust firewall to Python LLM agent."""

import asyncio
import json
import logging
import os
import signal
import sys
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from agent.state import ThreatFeatures
from agent.graph import FirewallAgentGraph
from agent.llm import NVIDIA_LLM

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("fwwai-agent")

SOCKET_PATH = "/tmp/fwwai_agent.sock"


class AgentServer:
    def __init__(self):
        self.llm = NVIDIA_LLM()
        self.graph = FirewallAgentGraph(self.llm)
        self.server: Optional[asyncio.AbstractServer] = None

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        """Handle a single client connection (length-delimited JSON)."""
        addr = writer.get_extra_info("peername")
        logger.info("Client connected: %s", addr)

        try:
            while True:
                # Read 4-byte length prefix
                length_bytes = await reader.readexactly(4)
                length = int.from_bytes(length_bytes, "big")

                # Read the JSON payload
                data = await reader.readexactly(length)
                request = json.loads(data.decode("utf-8"))

                features = ThreatFeatures(**request["features"])
                logger.info("Received features from %s -> %s", features.src_ip, features.dst_ip)

                # Run through LangGraph agent
                final_state = await self.graph.classify(features)

                # Build response
                response = {
                    "verdict": {
                        "severity": final_state.final_severity,
                        "confidence": final_state.final_confidence,
                        "reason": final_state.final_reason,
                        "action": final_state.final_action,
                        "recommended_duration_secs": None,
                    },
                    "guardrail_passed": final_state.guardrail_passed,
                    "guardrail_messages": final_state.guardrail_messages,
                }

                response_bytes = json.dumps(response).encode("utf-8")
                writer.write(len(response_bytes).to_bytes(4, "big"))
                writer.write(response_bytes)
                await writer.drain()

        except asyncio.IncompleteReadError:
            logger.info("Client disconnected: %s", addr)
        except Exception as e:
            logger.error("Error handling client %s: %s", addr, e)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self):
        """Start the Unix socket server."""
        # Remove existing socket if present
        if os.path.exists(SOCKET_PATH):
            os.unlink(SOCKET_PATH)

        self.server = await asyncio.start_unix_server(
            self.handle_client,
            path=SOCKET_PATH,
        )
        logger.info("AI Firewall agent listening on %s", SOCKET_PATH)

        async with self.server:
            await self.server.serve_forever()

    async def stop(self):
        if self.server:
            self.server.close()
            await self.server.wait_closed()
        if os.path.exists(SOCKET_PATH):
            os.unlink(SOCKET_PATH)


async def main():
    server = AgentServer()

    loop = asyncio.get_running_loop()
    stop_event = asyncio.Event()

    def handle_signal():
        logger.info("Received shutdown signal")
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, handle_signal)

    try:
        await server.start()
        await stop_event.wait()
    finally:
        await server.stop()
        logger.info("Agent server stopped")


if __name__ == "__main__":
    asyncio.run(main())

# server.py
import asyncio
import websockets

clients = set()
last_key = None  # remember the last public key we got

async def handler(ws):
    global last_key
    clients.add(ws)

    # Send the stored key to the new client (if exists)
    if last_key:
        await ws.send(last_key)

    try:
        async for msg in ws:
            # If this looks like a PEM key, remember it
            if msg.startswith("-----BEGIN PUBLIC KEY-----"):
                last_key = msg

            # Relay to everyone else
            for client in clients:
                if client != ws:
                    await client.send(msg)
    finally:
        clients.remove(ws)

async def main():
    async with websockets.serve(handler, "localhost", 8080):
        print("Relay running on ws://localhost:8080")
        await asyncio.Future()  # run forever

asyncio.run(main())
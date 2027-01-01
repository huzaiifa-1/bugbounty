"""Small HTTP/2 server for race.py: every answer says how many requests were completed by ONE read from the network."""
import datetime, pathlib, socket, ssl, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import h2.config, h2.connection, h2.events

k = ec.generate_private_key(ec.SECP256R1()); n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab")]); now = datetime.datetime.now(datetime.timezone.utc); d = datetime.timedelta(days=1)
c = x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1).not_valid_before(now - d).not_valid_after(now + d).sign(k, hashes.SHA256())
f = pathlib.Path(sys.argv[1]) / "lab.pem"; f.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()) + c.public_bytes(serialization.Encoding.PEM))
x = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH); x.load_cert_chain(f); x.set_alpn_protocols(["h2"])
s = socket.create_server(("127.0.0.1", 5443))
while True:
    a = x.wrap_socket(s.accept()[0], server_side=True); p = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False)); p.initiate_connection(); a.sendall(p.data_to_send())
    while b := a.recv(65535):
        done = [e.stream_id for e in p.receive_data(b) if isinstance(e, h2.events.StreamEnded)]
        for i in done: p.send_headers(i, [(":status", "200")]); p.send_data(i, f"together {len(done)}".encode(), end_stream=True)
        a.sendall(p.data_to_send())

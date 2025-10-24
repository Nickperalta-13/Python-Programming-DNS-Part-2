import dns.message
import dns.rdatatype
import dns.rdataclass
import dns.rdtypes
import dns.rdtypes.ANY
from dns.rdtypes.ANY.MX import MX
from dns.rdtypes.ANY.SOA import SOA
import dns.rdata
import socket
import threading
import signal
import os
import sys

import hashlib
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64

# Generate AES key using PBKDF2HMAC
def generate_aes_key(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        iterations=100000,
        salt=salt,
        length=32
    )
    key = kdf.derive(password.encode('utf-8'))
    key = base64.urlsafe_b64encode(key)
    return key

# Encrypt data using AES (Fernet)
def encrypt_with_aes(input_string, password, salt):
    key = generate_aes_key(password, salt)
    f = Fernet(key)
    encrypted_data = f.encrypt(input_string.encode('utf-8'))
    return encrypted_data    

# Decrypt data using AES (Fernet)
def decrypt_with_aes(encrypted_data, password, salt):
    key = generate_aes_key(password, salt)
    f = Fernet(key)
    decrypted_data = f.decrypt(encrypted_data)
    return decrypted_data.decode('utf-8')

# Define encryption parameters
salt = b'Tandon'  # Salt must be a byte-object
password = "nep7700@nyu.edu"  # Replace with your NYU email
input_string = "AlwaysWatching"  # Secret data to encrypt

# Encrypt the data
encrypted_value = encrypt_with_aes(input_string, password, salt)

# Store Encrypted Secret in a TXT record
dns_records = {
    'example.com.': {
        dns.rdatatype.A: '192.168.1.101',
        dns.rdatatype.AAAA: '2001:0db8:85a3:0000:0000:8a2e:0370:7334',
        dns.rdatatype.MX: [(10, 'mail.example.com.')],
        dns.rdatatype.CNAME: 'www.example.com.',
        dns.rdatatype.NS: 'ns.example.com.',
        dns.rdatatype.TXT: ('This is a TXT record',),
        dns.rdatatype.SOA: (
            'ns1.example.com.',
            'admin.example.com.',
            2023081401,
            3600,
            1800,
            604800,
            86400,
        ),
    },
    # Additional required records
    'safebank.com.': {dns.rdatatype.A: '192.168.1.102'},
    'google.com.': {dns.rdatatype.A: '192.168.1.103'},
    'legitsite.com.': {dns.rdatatype.A: '192.168.1.104'},
    'yahoo.com.': {dns.rdatatype.A: '192.168.1.105'},
    'nyu.edu.': {
        dns.rdatatype.A: '192.168.1.106',
        dns.rdatatype.TXT: (str(encrypted_value),),  # Store encrypted secret as a string
        dns.rdatatype.MX: [(10, 'mxa-00256a01.gslb.pphosted.com.')],
        dns.rdatatype.AAAA: '2001:0db8:85a3:0000:0000:8a2e:0373:7312',
        dns.rdatatype.NS: 'ns1.nyu.edu.',
    }
}

# DNS Server Function
def run_dns_server():
    # Create a UDP socket for DNS communication
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_socket.bind(("127.0.0.1", 53))  # Listen on all interfaces, port 53

    while True:
        try:
            # Receive data from a client
            data, addr = server_socket.recvfrom(1024)
            request = dns.message.from_wire(data)  # Convert raw data to a DNS request
            response = dns.message.make_response(request)  # Create a response object

            # Extract question details
            question = request.question[0]
            qname = question.name.to_text()
            qtype = question.rdtype

            # Check if we have a record for the requested domain
            if qname in dns_records and qtype in dns_records[qname]:
                answer_data = dns_records[qname][qtype]
                rdata_list = []

                if qtype == dns.rdatatype.TXT and qname == "nyu.edu.":  
                    # Retrieve the encrypted TXT record correctly
                    encrypted_value = answer_data[0].encode('utf-8')  # Convert stored string back to bytes
                    try:
                        decrypted_value = decrypt_with_aes(encrypted_value, password, salt)
                        print(f"Decrypted TXT record for {qname}: {decrypted_value}")  # Debugging output
                    except Exception as e:
                        print(f"Decryption error for {qname}: {e}")

                    # Store the encrypted data in the TXT response
                    rdata_list.append(dns.rdata.from_text(dns.rdataclass.IN, qtype, answer_data[0]))
                
                elif qtype == dns.rdatatype.MX:
                    for pref, server in answer_data:
                        rdata_list.append(MX(dns.rdataclass.IN, dns.rdatatype.MX, pref, server))
                elif qtype == dns.rdatatype.SOA:
                    mname, rname, serial, refresh, retry, expire, minimum = answer_data
                    rdata = SOA(dns.rdataclass.IN, dns.rdatatype.SOA, mname, rname, serial, refresh, retry, expire, minimum)
                    rdata_list.append(rdata)
                else:
                    if isinstance(answer_data, str):
                        rdata_list = [dns.rdata.from_text(dns.rdataclass.IN, qtype, answer_data)]
                    else:
                        rdata_list = [dns.rdata.from_text(dns.rdataclass.IN, qtype, data) for data in answer_data]

                # Add records to response
                for rdata in rdata_list:
                    rrset = dns.rrset.RRset(question.name, dns.rdataclass.IN, qtype)
                    rrset.add(rdata)
                    response.answer.append(rrset)

            # Set Authoritative Answer (AA) flag
            response.flags |= 1 << 10

            # Send response back to client
            server_socket.sendto(response.to_wire(), addr)
            print(f"Responding to: {qname}")

        except KeyboardInterrupt:
            print("\nShutting down the DNS server...")
            server_socket.close()
            sys.exit(0)

# Function to allow quitting the DNS server
def run_dns_server_user():
    print("Input 'q' and hit 'enter' to quit")
    print("DNS server is running...")

    def user_input():
        while True:
            cmd = input()
            if cmd.lower() == 'q':
                print('Quitting...')
                os.kill(os.getpid(), signal.SIGINT)

    input_thread = threading.Thread(target=user_input)
    input_thread.daemon = True
    input_thread.start()
    run_dns_server()

if __name__ == '__main__':
    run_dns_server_user()
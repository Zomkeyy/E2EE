from Crypto.PublicKey import RSA

def generate_keys():
    key = RSA.generate(2048)

    private_key = key.export_key()
    public_key = key.publickey().export_key()

    with open("client_private.pem", "wb") as f:
        f.write(private_key)

    with open("client_public.pem", "wb") as f:
        f.write(public_key)

    print("RSA Key Pair generated!")

generate_keys()

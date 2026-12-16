package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"

	kms "cloud.google.com/go/kms/apiv1"
	"github.com/tink-crypto/tink-go-gcpkms/v2/integration/gcpkms"
	"github.com/tink-crypto/tink-go/v2/aead"
	"github.com/tink-crypto/tink-go/v2/core/registry"
	"github.com/tink-crypto/tink-go/v2/insecurecleartextkeyset"

	"github.com/tink-crypto/tink-go/v2/keyset"
)

func main() {
	const keyURI = "gcp-kms://projects/core-eso/locations/us-central1/keyRings/mykeyring/cryptoKeys/key1"
	ctx := context.Background()
	gcpclient, err := gcpkms.NewClient(ctx, keyURI)
	if err != nil {
		log.Fatal(err)
	}
	registry.RegisterKMSClient(gcpclient)

	// a, err := gcpclient.GetAEAD(keyURI)
	// if err != nil {
	// 	log.Fatal(err)
	// }

	dek := aead.AES128CTRHMACSHA256KeyTemplate()
	template, err := aead.CreateKMSEnvelopeAEADKeyTemplate(keyURI, dek)
	if err != nil {
		log.Fatal(err)
	}
	handle, err := keyset.NewHandle(template)
	if err != nil {
		log.Fatal(err)
	}

	buf := new(bytes.Buffer)
	w := keyset.NewJSONWriter(buf)
	err = insecurecleartextkeyset.Write(handle, w)
	if err != nil {
		log.Fatal(err)
	}

	var prettyJSON bytes.Buffer
	error := json.Indent(&prettyJSON, buf.Bytes(), "", "\t")
	if error != nil {
		log.Fatalf("JSON parse error: %v ", error)

	}
	log.Printf("Tink Keyset: %s\n", prettyJSON.String())

	a, err := aead.New(handle)
	if err != nil {
		log.Fatal(err)
	}

	ct, err := a.Encrypt([]byte("this data needs to be encrypted"), []byte("this data needs to be authenticated, but not encrypted"))
	if err != nil {
		log.Fatal(err)
	}

	d, err := a.Decrypt(ct, []byte("this data needs to be authenticated, but not encrypted"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s\n", string(d))

	kmsClient, err := kms.NewKeyManagementClient(ctx)
	if err != nil {
		log.Fatalf("kms.NewKeyManagementClient failed: %v", err)
	}
	defer kmsClient.Close()

	keyURIs := "projects/core-eso/locations/us-central1/keyRings/tkr1/cryptoKeys/rsa1/cryptoKeyVersions/1"

	signer, err := gcpkms.NewGRPCSigner(ctx, keyURIs, kmsClient)
	if err != nil {
		log.Fatalf("failed to create gRPC signer: %v", err)
	}
	data := []byte("payload to sign")
	sig, err := signer.Sign(data)
	if err != nil {
		log.Fatalf("signing failed: %v", err)
	}
	fmt.Printf("Signature (%d bytes): %x\n", len(sig), sig)

}

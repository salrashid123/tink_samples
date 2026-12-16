package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"

	"github.com/tink-crypto/tink-go/v2/insecurecleartextkeyset"
	hpkepb "github.com/tink-crypto/tink-go/v2/proto/hpke_go_proto"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
	"google.golang.org/protobuf/proto"

	"github.com/tink-crypto/tink-go/v2/hybrid"

	"github.com/tink-crypto/tink-go/v2/keyset"
)

func createHPKEKeyTemplate(kem hpkepb.HpkeKem, kdf hpkepb.HpkeKdf, aead hpkepb.HpkeAead, outputPrefixType tinkpb.OutputPrefixType) (*tinkpb.KeyTemplate, error) {
	format := &hpkepb.HpkeKeyFormat{
		Params: &hpkepb.HpkeParams{
			Kem:  kem,
			Kdf:  kdf,
			Aead: aead,
		},
	}
	serializedFormat, err := proto.Marshal(format)
	if err != nil {
		return nil, err
	}
	return &tinkpb.KeyTemplate{
		TypeUrl:          "type.googleapis.com/google.crypto.tink.HpkePrivateKey",
		Value:            serializedFormat,
		OutputPrefixType: outputPrefixType,
	}, nil
}

func main() {
	// 1. Generate a new HPKE private keyset using X25519, HKDF-SHA256, and AES-256-GCM

	ML_KEM768_HKDF_SHA256_HKDF_SHA256_AES_256_GCM_Key_Template, err := createHPKEKeyTemplate(
		hpkepb.HpkeKem_ML_KEM768,
		hpkepb.HpkeKdf_HKDF_SHA256,
		hpkepb.HpkeAead_AES_256_GCM,
		tinkpb.OutputPrefixType_RAW,
	)

	privHandle, err := keyset.NewHandle(ML_KEM768_HKDF_SHA256_HKDF_SHA256_AES_256_GCM_Key_Template)
	if err != nil {
		log.Fatalf("failed to create private keyset handle: %v", err)
	}

	khPub, err := privHandle.Public()
	if err != nil {
		log.Fatal(err)
	}

	buf := new(bytes.Buffer)
	w := keyset.NewJSONWriter(buf)
	err = insecurecleartextkeyset.Write(khPub, w)
	if err != nil {
		log.Fatal(err)
	}

	var prettyJSON bytes.Buffer
	error := json.Indent(&prettyJSON, buf.Bytes(), "", "\t")
	if error != nil {
		log.Fatalf("JSON parse error: %v ", error)

	}
	log.Printf("Tink Keyset: %s\n", prettyJSON.String())

	var prettyJSON2 bytes.Buffer
	buf2 := new(bytes.Buffer)
	w2 := keyset.NewJSONWriter(buf2)
	err = insecurecleartextkeyset.Write(privHandle, w2)
	if err != nil {
		log.Fatal(err)
	}

	error = json.Indent(&prettyJSON2, buf2.Bytes(), "", "\t")
	if error != nil {
		log.Fatalf("JSON parse error: %v ", error)

	}
	log.Printf("Tink Keyset: %s\n", prettyJSON2.String())

	// 2. Extract the public keyset handle (this is shared with the sender)
	pubHandle, err := privHandle.Public()
	if err != nil {
		log.Fatalf("failed to extract public keyset handle: %v", err)
	}

	// 3. Encrypt data using the recipient's public key
	encrypter, err := hybrid.NewHybridEncrypt(pubHandle)
	if err != nil {
		log.Fatalf("failed to create hybrid encrypter: %v", err)
	}

	plaintext := []byte("Sensitive payload data")
	// Context info binds the ciphertext to a specific context (optional, can be nil)
	contextInfo := []byte("header-metadata-or-session-id")

	ciphertext, err := encrypter.Encrypt(plaintext, contextInfo)
	if err != nil {
		log.Fatalf("encryption failed: %v", err)
	}

	// 4. Decrypt data using the recipient's private key
	decrypter, err := hybrid.NewHybridDecrypt(privHandle)
	if err != nil {
		log.Fatalf("failed to create hybrid decrypter: %v", err)
	}

	decrypted, err := decrypter.Decrypt(ciphertext, contextInfo)
	if err != nil {
		log.Fatalf("decryption failed: %v", err)
	}

	fmt.Printf("Original:  %s\n", plaintext)
	fmt.Printf("Decrypted: %s\n", decrypted)
}

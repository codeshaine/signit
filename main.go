package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
)

const FILE_NAME = "passport.txt"

func main() {
	privateKey, publicKey := CreateKeys()
	hash := ReadAndReturnHash(FILE_NAME)

	signature, err := Sign(privateKey, hash)
	if err != nil {
		log.Fatal("error while signing:", err)
	}

	WriteSignatureToFile(signature)

	err = Verify(publicKey, hash, signature)
	if err != nil {
		log.Fatal("error while verifying:", err)
	}

	fmt.Println("\nGREAT Its verified!!")

}

func Sign(privateKey *rsa.PrivateKey, hash [32]byte) ([]byte, error) {
	return rsa.SignPKCS1v15(rand.Reader, privateKey, crypto.SHA256, hash[:])
}

func Verify(publicKey *rsa.PublicKey, hash [32]byte, sign []byte) error {
	return rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, hash[:], sign)
}

func WriteSignatureToFile(b []byte) {
	encoded := base64.StdEncoding.EncodeToString(b)
	err := os.WriteFile("signature.txt", []byte(encoded), 0644)
	if err != nil {
		log.Fatal("error while writing signature: ", err)
	}
}

func ReadAndReturnHash(filename string) [32]byte {
	file, err := os.OpenFile(filename, os.O_RDWR, 0666)
	if err != nil {
		log.Fatal("error: ", err)
	}
	defer file.Close()

	data, err := io.ReadAll(file)
	if err != nil {
		log.Fatal("error: ", err)
	}
	return sha256.Sum256(data)
}

// NEVER TALK ABOUT THIS FUNTION, IT'S JUST SUPERIOR FUNCTION DESIGN /:
func CreateKeys() (*rsa.PrivateKey, *rsa.PublicKey) {
	//generating the private and public key if it not present
	var privateKey *rsa.PrivateKey
	var publicKey *rsa.PublicKey
	var err error
	var privFile, pubFile *os.File
	var pubFileBytes []byte
	var privFileBytes []byte
	var block *pem.Block

read_keys:
	privFile, err = os.OpenFile("private.pem", os.O_RDWR, 0666)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			goto create_keys
		}
		log.Fatal("error: ", err)
	}

	privFileBytes, err = io.ReadAll(privFile)
	if err != nil {
		log.Fatal("error: ", err)
	}
	privFile.Close()

	block, _ = pem.Decode(privFileBytes)

	privateKey, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		log.Fatal("error: ", err)
	}

	pubFile, err = os.OpenFile("public.pem", os.O_RDWR, 0666)
	if err != nil {
		log.Fatal("error: ", err)
	}

	pubFileBytes, err = io.ReadAll(pubFile)
	if err != nil {
		log.Fatal("error: ", err)
	}
	pubFile.Close()

	block, _ = pem.Decode(pubFileBytes)

	publicKey, err = x509.ParsePKCS1PublicKey(block.Bytes)
	if err != nil {
		log.Fatal("error: ", err)
	}

	return privateKey, publicKey

create_keys:
	privateKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal("error: ", err)
	}

	privFile, err = os.OpenFile("private.pem", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0666)
	if err != nil {
		log.Fatal("error: ", err)
	}

	pem.Encode(privFile, &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	})
	privFile.Close()

	pubFile, err = os.OpenFile("public.pem", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0666)
	if err != nil {
		log.Fatal("error: ", err)
	}

	pem.Encode(pubFile, &pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: x509.MarshalPKCS1PublicKey(&privateKey.PublicKey),
	})
	pubFile.Close()
	goto read_keys
}

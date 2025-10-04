package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"syscall"

	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/term"
)

const (
	saltLength = 16
	iterations = 10000 // 迭代次数，根据安全需求调整
	keyLength  = 32    // AES-256 密钥长度
)

// 加密私钥
func encryptPrivateKey(privateKey string, password []byte) (string, string, error) {
	// 生成随机盐值
	salt := make([]byte, saltLength)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", "", err
	}
	saltHex := hex.EncodeToString(salt)

	// 使用 PBKDF2 派生密钥
	derivedKey := pbkdf2.Key(password, salt, iterations, keyLength, sha256.New)

	// 创建 AES cipher
	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		return "", "", err
	}

	// 创建 GCM
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return "", "", err
	}

	// 生成 nonce
	nonce := make([]byte, aesGCM.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return "", "", err
	}

	// 加密私钥
	privateKeyBytes := []byte(privateKey)
	ciphertext := aesGCM.Seal(nonce, nonce, privateKeyBytes, nil)
	ciphertextHex := hex.EncodeToString(ciphertext)

	return ciphertextHex, saltHex, nil
}

// 解密私钥
func decryptPrivateKey(ciphertextHex string, saltHex string, password []byte) (string, error) {
	// 将十六进制字符串转换为字节切片
	ciphertext, err := hex.DecodeString(ciphertextHex)
	if err != nil {
		return "", err
	}
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		return "", err
	}

	// 使用 PBKDF2 派生密钥
	derivedKey := pbkdf2.Key(password, salt, iterations, keyLength, sha256.New)

	// 创建 AES cipher
	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		return "", err
	}

	// 创建 GCM
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	// 获取 nonce
	nonceSize := aesGCM.NonceSize()
	if len(ciphertext) < nonceSize {
		return "", fmt.Errorf("密文长度无效")
	}
	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]

	// 解密
	plaintext, err := aesGCM.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}

	return string(plaintext), nil
}

func main() {
	// 提示用户选择操作
	fmt.Println("请选择操作:")
	fmt.Println("1. 加密私钥")
	fmt.Println("2. 解密私钥")
	fmt.Print("请输入选项 (1 或 2): ")

	var choice int
	_, err := fmt.Scanln(&choice)
	if err != nil {
		fmt.Println("读取选项失败:", err)
		os.Exit(1)
	}

	switch choice {
	case 1:
		// 读取私钥
		fmt.Print("请输入你的 EVM 私钥: ")
		var privateKey string
		_, err = fmt.Scanln(&privateKey)
		if err != nil {
			fmt.Println("读取私钥失败:", err)
			os.Exit(1)
		}

		// 读取密码 (隐藏输入)
		fmt.Print("请输入你的密码: ")
		bytePassword, err := term.ReadPassword(int(syscall.Stdin))
		if err != nil {
			fmt.Println("读取密码失败:", err)
			os.Exit(1)
		}
		fmt.Println() // 换行

		// 加密
		ciphertext, salt, err := encryptPrivateKey(privateKey, bytePassword)
		if err != nil {
			fmt.Println("加密失败:", err)
			os.Exit(1)
		}
		fmt.Println("加密后的私钥:", ciphertext)
		fmt.Println("盐值:", salt)

	case 2:
		// 读取加密后的私钥
		fmt.Print("请输入要解密的私钥 (十六进制字符串): ")
		var ciphertextHex string
		_, err = fmt.Scanln(&ciphertextHex)
		if err != nil {
			fmt.Println("读取加密后的私钥失败:", err)
			os.Exit(1)
		}

		// 读取盐值
		fmt.Print("请输入盐值 (十六进制字符串): ")
		var saltHex string
		_, err = fmt.Scanln(&saltHex)
		if err != nil {
			fmt.Println("读取盐值失败:", err)
			os.Exit(1)
		}

		// 读取密码 (隐藏输入)
		fmt.Print("请输入你的密码: ")
		bytePassword, err := term.ReadPassword(int(syscall.Stdin))
		if err != nil {
			fmt.Println("读取密码失败:", err)
			os.Exit(1)
		}
		fmt.Println() // 换行

		// 解密
		decryptedPrivateKey, err := decryptPrivateKey(ciphertextHex, saltHex, bytePassword)
		if err != nil {
			fmt.Println("解密失败:", err)
			os.Exit(1)
		}
		fmt.Println("解密后的私钥:", decryptedPrivateKey)

	default:
		fmt.Println("无效的选项。")
		os.Exit(1)
	}
}

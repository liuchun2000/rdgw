package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const maxClientHelloSize = 64 * 1024

// readClientHello 逐 record 读取首个完整 ClientHello 握手消息并返回 SNI。
// 握手消息允许跨多个 TLS record；consumed 为所有已消费的原始字节，
// 调用方在切换 TLS 或透传时必须完整回放，且解析失败时同样返回以便原样兜底。
func readClientHello(br *bufio.Reader) (string, []byte, error) {
	var consumed []byte
	var handshake []byte
	for {
		header := make([]byte, 5)
		if _, err := io.ReadFull(br, header); err != nil {
			return "", consumed, err
		}
		if header[0] != 0x16 || header[1] != 0x03 {
			return "", consumed, errors.New("not a TLS handshake record")
		}
		recLen := int(binary.BigEndian.Uint16(header[3:5]))
		if recLen == 0 || recLen > 64*1024 {
			return "", consumed, fmt.Errorf("invalid TLS record length %d", recLen)
		}
		if len(handshake)+recLen > maxClientHelloSize {
			return "", consumed, errors.New("ClientHello too large")
		}
		record := make([]byte, 5+recLen)
		copy(record, header)
		if _, err := io.ReadFull(br, record[5:]); err != nil {
			return "", consumed, err
		}
		consumed = append(consumed, record...)
		if len(handshake) == 0 && record[5] != 0x01 {
			return "", consumed, errors.New("first TLS handshake message is not ClientHello")
		}
		handshake = append(handshake, record[5:]...)
		if len(handshake) < 4 {
			continue
		}
		msgLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
		if msgLen < 2 || 4+msgLen > maxClientHelloSize {
			return "", consumed, fmt.Errorf("invalid ClientHello length %d", msgLen)
		}
		if len(handshake) >= 4+msgLen {
			sni, err := parseSNI(handshake[4 : 4+msgLen])
			return sni, consumed, err
		}
	}
}

// parseSNI 解析 ClientHello 主体中的 server_name 扩展；缺失 SNI 时返回空字符串而非错误。
func parseSNI(body []byte) (string, error) {
	pos := 0
	skip := func(n int) error {
		if n < 0 || n > len(body)-pos {
			return errors.New("truncated ClientHello")
		}
		pos += n
		return nil
	}
	u8 := func() (int, error) {
		if err := skip(1); err != nil {
			return 0, err
		}
		return int(body[pos-1]), nil
	}
	u16 := func() (int, error) {
		if err := skip(2); err != nil {
			return 0, err
		}
		return int(binary.BigEndian.Uint16(body[pos-2 : pos])), nil
	}
	if err := skip(2 + 32); err != nil { // legacy_version + random
		return "", err
	}
	sidLen, err := u8()
	if err != nil || sidLen > 32 {
		return "", errors.New("invalid session ID length")
	}
	if err := skip(sidLen); err != nil {
		return "", err
	}
	cipherLen, err := u16()
	if err != nil || cipherLen%2 != 0 {
		return "", errors.New("invalid cipher suites length")
	}
	if err := skip(cipherLen); err != nil {
		return "", err
	}
	compLen, err := u8()
	if err != nil || compLen > 64 {
		return "", errors.New("invalid compression methods length")
	}
	if err := skip(compLen); err != nil {
		return "", err
	}
	extLen, err := u16()
	if err != nil {
		return "", err
	}
	if err := skip(extLen); err != nil {
		return "", err
	}
	// 扩展段起点为 pos - extLen，逐项扫描 server_name(0x0000)。
	end := pos
	pos -= extLen
	for pos+4 <= end {
		extType := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		extSize := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if extSize > end-pos {
			return "", errors.New("truncated ClientHello extension")
		}
		if extType == 0x0000 {
			list := body[pos : pos+extSize]
			if len(list) < 5 {
				return "", errors.New("invalid SNI extension")
			}
			nameLen := int(binary.BigEndian.Uint16(list[3:5]))
			if list[2] != 0x00 || 5+nameLen > len(list) || nameLen == 0 {
				return "", errors.New("invalid SNI host name")
			}
			return string(list[5 : 5+nameLen]), nil
		}
		pos += extSize
	}
	return "", nil
}

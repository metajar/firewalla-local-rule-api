package main

import (
	"bufio"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// RedisClient is a minimal RESP-protocol Redis client using only stdlib.
type RedisClient struct {
	addr string
}

func NewRedisClient(addr string) *RedisClient {
	return &RedisClient{addr: addr}
}

func (r *RedisClient) dial() (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", r.addr, 3*time.Second)
	if err != nil {
		return nil, fmt.Errorf("redis connect %s: %w", r.addr, err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	return conn, nil
}

// Do sends a RESP command and returns the raw reply.
func (r *RedisClient) Do(args ...string) (interface{}, error) {
	conn, err := r.dial()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if err := writeCommand(conn, args...); err != nil {
		return nil, err
	}
	return readReply(bufio.NewReader(conn))
}

func writeCommand(conn net.Conn, args ...string) error {
	var sb strings.Builder
	fmt.Fprintf(&sb, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&sb, "$%d\r\n%s\r\n", len(a), a)
	}
	_, err := fmt.Fprint(conn, sb.String())
	return err
}

func readReply(r *bufio.Reader) (interface{}, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if len(line) == 0 {
		return nil, fmt.Errorf("empty reply")
	}

	switch line[0] {
	case '+': // simple string
		return line[1:], nil
	case '-': // error
		return nil, fmt.Errorf("redis error: %s", line[1:])
	case ':': // integer
		n, err := strconv.ParseInt(line[1:], 10, 64)
		return n, err
	case '$': // bulk string
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return nil, err
		}
		if n == -1 {
			return nil, nil
		}
		buf := make([]byte, n+2)
		if _, err := r.Read(buf); err != nil {
			return nil, err
		}
		return string(buf[:n]), nil
	case '*': // array
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return nil, err
		}
		if n == -1 {
			return nil, nil
		}
		arr := make([]interface{}, n)
		for i := range arr {
			arr[i], err = readReply(r)
			if err != nil {
				return nil, err
			}
		}
		return arr, nil
	}
	return nil, fmt.Errorf("unknown reply type: %q", line)
}

// Helpers

func (r *RedisClient) ZRange(key string, start, stop int) ([]string, error) {
	reply, err := r.Do("ZRANGE", key, strconv.Itoa(start), strconv.Itoa(stop))
	if err != nil {
		return nil, err
	}
	return toStringSlice(reply)
}

func (r *RedisClient) HGetAll(key string) (map[string]string, error) {
	reply, err := r.Do("HGETALL", key)
	if err != nil {
		return nil, err
	}
	arr, err := toStringSlice(reply)
	if err != nil {
		return nil, err
	}
	m := make(map[string]string, len(arr)/2)
	for i := 0; i+1 < len(arr); i += 2 {
		m[arr[i]] = arr[i+1]
	}
	return m, nil
}

func (r *RedisClient) HSet(key, field, value string) error {
	_, err := r.Do("HSET", key, field, value)
	return err
}

func (r *RedisClient) HDel(key string, fields ...string) error {
	args := append([]string{"HDEL", key}, fields...)
	_, err := r.Do(args...)
	return err
}

func (r *RedisClient) HGet(key, field string) (string, error) {
	reply, err := r.Do("HGET", key, field)
	if err != nil {
		return "", err
	}
	if reply == nil {
		return "", nil
	}
	s, ok := reply.(string)
	if !ok {
		return "", fmt.Errorf("unexpected type")
	}
	return s, nil
}

func (r *RedisClient) SMembers(key string) ([]string, error) {
	reply, err := r.Do("SMEMBERS", key)
	if err != nil {
		return nil, err
	}
	return toStringSlice(reply)
}

func (r *RedisClient) Publish(channel, message string) error {
	_, err := r.Do("PUBLISH", channel, message)
	return err
}

func toStringSlice(v interface{}) ([]string, error) {
	if v == nil {
		return nil, nil
	}
	arr, ok := v.([]interface{})
	if !ok {
		return nil, fmt.Errorf("expected array, got %T", v)
	}
	out := make([]string, len(arr))
	for i, item := range arr {
		if item == nil {
			out[i] = ""
			continue
		}
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("expected string element, got %T", item)
		}
		out[i] = s
	}
	return out, nil
}

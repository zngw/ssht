// Package forward 管理端口转发的运行时连接(纯内存, 重启后全部断开)
package forward

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/zngw/ssht/internal/store"
)

// 保活与自动重连参数(变量形式便于测试调整)
var (
	keepaliveInterval = 30 * time.Second // 保活间隔
	keepaliveTimeout  = 10 * time.Second // 单次保活请求超时
	reconnectMinDelay = time.Second      // 首次重连等待
	reconnectMaxDelay = 30 * time.Second // 重连等待上限
)

// ConnState 是一条转发的运行时状态
type ConnState struct {
	Status  string // connecting / connected / reconnecting / disconnected / error
	Err     string
	Conns   int32 // 正在代理的活动连接数
	Attempt int   // 自动重连已尝试次数
	cancel  context.CancelFunc
	stop    func()
}

// StatusItem 是返回给前端 JSON 的状态
type StatusItem struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Tag     string `json:"tag"`
	Status  string `json:"status"`
	Err     string `json:"err"`
	Conns   int32  `json:"conns"`
	Attempt int    `json:"attempt"`
}

// Manager 管理所有端口转发连接
type Manager struct {
	mu     sync.Mutex
	store  *store.Store
	states map[string]*ConnState
}

// NewManager 绑定数据存储创建转发管理器
func NewManager(s *store.Store) *Manager {
	return &Manager{store: s, states: make(map[string]*ConnState)}
}

// State 返回某条转发的当前状态快照
func (m *Manager) State(id string) ConnState {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.states[id]; ok {
		return ConnState{
			Status:  st.Status,
			Err:     st.Err,
			Conns:   atomic.LoadInt32(&st.Conns),
			Attempt: st.Attempt,
		}
	}
	return ConnState{Status: "disconnected"}
}

func (m *Manager) setState(id string, status, errMsg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.states[id]; ok {
		st.Status = status
		st.Err = errMsg
	}
}

// AllStatus 返回所有转发的状态列表
func (m *Manager) AllStatus() []StatusItem {
	data := m.store.Snapshot()
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]StatusItem, 0, len(data.Forwards))
	for _, f := range data.Forwards {
		item := StatusItem{ID: f.ID, Name: f.Name, Tag: f.Tag, Status: "disconnected"}
		if st, ok := m.states[f.ID]; ok {
			item.Status = st.Status
			item.Err = st.Err
			item.Conns = atomic.LoadInt32(&st.Conns)
			item.Attempt = st.Attempt
		}
		out = append(out, item)
	}
	return out
}

// Connect 建立一条端口转发, 等价于 ssh -N -L LocalPort:TargetAddr User@ServerAddr
// 连接建立成功后会启动保活; 之后若被动断开会自动重连
func (m *Manager) Connect(f store.Forward) error {
	m.mu.Lock()
	if st, ok := m.states[f.ID]; ok && (st.Status == "connected" || st.Status == "connecting" || st.Status == "reconnecting") {
		m.mu.Unlock()
		return errors.New("该转发已处于连接状态")
	}
	ctx, cancel := context.WithCancel(context.Background())
	st := &ConnState{Status: "connecting", cancel: cancel}
	m.states[f.ID] = st
	m.mu.Unlock()

	client, ln, err := m.dialAndListen(f)
	if err != nil {
		cancel()
		m.setState(f.ID, "error", err.Error())
		return err
	}

	m.mu.Lock()
	cur, ok := m.states[f.ID]
	if !ok || cur != st {
		// 连接建立期间该转发被删除或断开
		m.mu.Unlock()
		cancel()
		_ = ln.Close()
		_ = client.Close()
		return errors.New("转发已被删除或断开")
	}
	st.Status = "connected"
	st.Err = ""
	st.Attempt = 0
	st.stop = func() {
		_ = ln.Close()
		_ = client.Close()
	}
	m.mu.Unlock()

	go m.run(ctx, f, st, client, ln)
	return nil
}

// dialAndListen 建立 SSH 连接并监听本地端口
func (m *Manager) dialAndListen(f store.Forward) (*ssh.Client, net.Listener, error) {
	auth, err := m.authFor(f)
	if err != nil {
		return nil, nil, err
	}
	cfg := &ssh.ClientConfig{
		User:            f.User,
		Auth:            []ssh.AuthMethod{auth},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // 简化处理; 如需校验主机密钥可改为 known_hosts 方案
		Timeout:         15 * time.Second,
	}
	client, err := ssh.Dial("tcp", f.ServerAddr, cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("SSH 连接失败: %w", err)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", f.LocalPort))
	if err != nil {
		_ = client.Close()
		return nil, nil, fmt.Errorf("本地端口监听失败: %w", err)
	}
	return client, ln, nil
}

// run 负责一条转发的完整生命周期: 运行当前会话, 被动断开后自动重连
func (m *Manager) run(ctx context.Context, f store.Forward, st *ConnState, client *ssh.Client, ln net.Listener) {
	err := m.runSession(ctx, st, client, ln, f.TargetAddr)
	if ctx.Err() != nil {
		return // 用户主动断开
	}

	delay := reconnectMinDelay
	attempt := 0
	for {
		attempt++
		m.mu.Lock()
		st.Status = "reconnecting"
		st.Err = err.Error()
		st.Attempt = attempt
		m.mu.Unlock()

		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}

		newClient, newLn, dialErr := m.dialAndListen(f)
		if dialErr == nil {
			m.mu.Lock()
			cur, ok := m.states[f.ID]
			if !ok || cur != st {
				m.mu.Unlock()
				_ = newLn.Close()
				_ = newClient.Close()
				return
			}
			st.Status = "connected"
			st.Err = ""
			st.Attempt = 0
			st.stop = func() {
				_ = newLn.Close()
				_ = newClient.Close()
			}
			m.mu.Unlock()

			err = m.runSession(ctx, st, newClient, newLn, f.TargetAddr)
			if ctx.Err() != nil {
				return
			}
			delay = reconnectMinDelay // 再次断开时从初始退避重新开始
			continue
		}

		// 认证失败通常意味着密码/密钥已变更, 继续重试可能触发账号锁定, 直接停止
		var authErr *ssh.ServerAuthError
		if errors.As(dialErr, &authErr) {
			m.mu.Lock()
			st.Status = "error"
			st.Err = dialErr.Error()
			st.Attempt = attempt
			m.mu.Unlock()
			return
		}

		err = dialErr
		delay *= 2
		if delay > reconnectMaxDelay {
			delay = reconnectMaxDelay
		}
	}
}

// runSession 运行一次连接: 接受本地连接 + 定期保活, 返回断开原因
func (m *Manager) runSession(ctx context.Context, st *ConnState, client *ssh.Client, ln net.Listener, target string) error {
	errCh := make(chan error, 2)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				errCh <- err
				return
			}
			go m.handleConn(st, client, conn, target)
		}
	}()

	go func() {
		ticker := time.NewTicker(keepaliveInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := keepaliveOnce(client); err != nil {
					errCh <- fmt.Errorf("保活失败: %w", err)
					return
				}
			}
		}
	}()

	select {
	case <-ctx.Done():
		_ = ln.Close()
		_ = client.Close()
		return ctx.Err()
	case err := <-errCh:
		_ = ln.Close()
		_ = client.Close()
		return err
	}
}

// handleConn 把一个本地连接通过 SSH 隧道代理到远端目标
func (m *Manager) handleConn(st *ConnState, client *ssh.Client, conn net.Conn, target string) {
	atomic.AddInt32(&st.Conns, 1)
	defer atomic.AddInt32(&st.Conns, -1)
	remote, err := client.Dial("tcp", target)
	if err != nil {
		_ = conn.Close()
		return
	}
	proxy(conn, remote)
}

// keepaliveOnce 发送一次保活请求, 超时视为连接已断
func keepaliveOnce(client *ssh.Client) error {
	done := make(chan error, 1)
	go func() {
		_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(keepaliveTimeout):
		return errors.New("保活请求超时")
	}
}

// Disconnect 断开一条转发(同时停止自动重连)
func (m *Manager) Disconnect(id string) {
	m.mu.Lock()
	st := m.states[id]
	if st == nil {
		m.mu.Unlock()
		return
	}
	cancel, stop := st.cancel, st.stop
	delete(m.states, id)
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if stop != nil {
		stop()
	}
}

// StopAll 断开全部转发(退出登录/重置/关服务时调用)
func (m *Manager) StopAll() {
	type item struct {
		cancel func()
		stop   func()
	}
	m.mu.Lock()
	items := make([]item, 0, len(m.states))
	for id, st := range m.states {
		items = append(items, item{cancel: st.cancel, stop: st.stop})
		delete(m.states, id)
	}
	m.mu.Unlock()

	for _, it := range items {
		if it.cancel != nil {
			it.cancel()
		}
		if it.stop != nil {
			it.stop()
		}
	}
}

func (m *Manager) authFor(f store.Forward) (ssh.AuthMethod, error) {
	if f.KeyID != "" {
		k, ok := m.store.GetKey(f.KeyID)
		if !ok {
			return nil, errors.New("所选密钥不存在")
		}
		signer, err := ssh.ParsePrivateKey([]byte(k.Content))
		if err != nil {
			return nil, fmt.Errorf("密钥解析失败: %w", err)
		}
		return ssh.PublicKeys(signer), nil
	}
	if f.Password != "" {
		return ssh.Password(f.Password), nil
	}
	return nil, errors.New("未配置认证方式(密码或密钥二选一)")
}

// proxy 在两个连接之间双向复制数据
func proxy(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		closeWrite(a)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		closeWrite(b)
	}()
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

func closeWrite(c net.Conn) {
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
}
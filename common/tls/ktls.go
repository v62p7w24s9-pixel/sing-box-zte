package tls

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/common/ktls"
	"github.com/sagernet/sing-box/common/zxsec"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	aTLS "github.com/sagernet/sing/common/tls"
)

type KTLSClientConfig struct {
	Config
	logger             logger.ContextLogger
	kernelTx, kernelRx bool
}

func attachOrFallbackKTLS(ctx context.Context, logger logger.ContextLogger, tlsConn aTLS.Conn, kernelTx, kernelRx bool) (aTLS.Conn, error) {
	state := tlsConn.ConnectionState()
	if !ktls.IsSupportedTLS13AESGCMSuite(state.Version, state.CipherSuite) {
		zxsec.RecordKTLSFallback()
		if logger != nil {
			logger.DebugContext(ctx, "ktls: negotiated TLS version/suite not eligible for PD0 kTLS, falling back to userspace/PD1")
		}
		return tlsConn, nil
	}
	kConn, err := ktls.NewConn(ctx, logger, tlsConn, kernelTx, kernelRx)
	if err != nil {
		if ktls.IsFallbackError(err) {
			zxsec.RecordKTLSFallback()
			if logger != nil {
				logger.DebugContext(ctx, "ktls: kernel ULP attach unavailable, falling back to userspace/PD1: ", err)
			}
			return tlsConn, nil
		}
		_ = tlsConn.Close()
		return nil, E.Cause(err, "initialize kernel TLS")
	}
	txUp, rxUp := kernelTx, kernelRx
	if q, ok := kConn.(interface{ KTLSOffloadState() (bool, bool) }); ok {
		txUp, rxUp = q.KTLSOffloadState()
	}
	zxsec.RecordKTLSUpgrade(txUp, rxUp)
	return kConn, nil
}

func (w *KTLSClientConfig) ClientHandshake(ctx context.Context, conn net.Conn) (aTLS.Conn, error) {
	tlsConn, err := aTLS.ClientHandshake(ctx, conn, w.Config)
	if err != nil {
		return nil, err
	}
	return attachOrFallbackKTLS(ctx, w.logger, tlsConn, w.kernelTx, w.kernelRx)
}

func (w *KTLSClientConfig) Clone() Config {
	return &KTLSClientConfig{
		w.Config.Clone(),
		w.logger,
		w.kernelTx,
		w.kernelRx,
	}
}

type KTlSServerConfig struct {
	ServerConfig
	logger             logger.ContextLogger
	kernelTx, kernelRx bool
}

func (w *KTlSServerConfig) ServerHandshake(ctx context.Context, conn net.Conn) (aTLS.Conn, error) {
	tlsConn, err := aTLS.ServerHandshake(ctx, conn, w.ServerConfig)
	if err != nil {
		return nil, err
	}
	return attachOrFallbackKTLS(ctx, w.logger, tlsConn, w.kernelTx, w.kernelRx)
}

func (w *KTlSServerConfig) Clone() Config {
	return &KTlSServerConfig{
		w.ServerConfig.Clone().(ServerConfig),
		w.logger,
		w.kernelTx,
		w.kernelRx,
	}
}

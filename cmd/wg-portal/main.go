package main

import (
	"context"
	"log/slog"
	"os"
	"syscall"
	"time"

	"github.com/go-playground/validator/v10"
	evbus "github.com/vardius/message-bus"
	"gorm.io/gorm/schema"

	"github.com/h44z/wg-portal/internal"
	"github.com/h44z/wg-portal/internal/adapters"
	"github.com/h44z/wg-portal/internal/adapters/policyroute"
	"github.com/h44z/wg-portal/internal/app"
	"github.com/h44z/wg-portal/internal/app/api/core"
	backendV0 "github.com/h44z/wg-portal/internal/app/api/v0/backend"
	handlersV0 "github.com/h44z/wg-portal/internal/app/api/v0/handlers"
	backendV1 "github.com/h44z/wg-portal/internal/app/api/v1/backend"
	handlersV1 "github.com/h44z/wg-portal/internal/app/api/v1/handlers"
	"github.com/h44z/wg-portal/internal/app/audit"
	"github.com/h44z/wg-portal/internal/app/auth"
	"github.com/h44z/wg-portal/internal/app/configfile"
	"github.com/h44z/wg-portal/internal/app/ha"
	"github.com/h44z/wg-portal/internal/app/mail"
	"github.com/h44z/wg-portal/internal/app/route"
	"github.com/h44z/wg-portal/internal/app/routing"
	"github.com/h44z/wg-portal/internal/app/transport"
	"github.com/h44z/wg-portal/internal/app/users"
	"github.com/h44z/wg-portal/internal/app/webhooks"
	"github.com/h44z/wg-portal/internal/app/wireguard"
	"github.com/h44z/wg-portal/internal/config"
)

// main entry point for WireGuard Portal
func main() {
	ctx := internal.SignalAwareContext(context.Background(), syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)

	slog.Info("Starting WireGuard Portal V2...", "version", internal.Version)

	cfg, err := config.GetConfig()
	internal.AssertNoError(err)
	internal.SetupLogging(cfg.Advanced.LogLevel, cfg.Advanced.LogPretty, cfg.Advanced.LogJson)

	cfg.LogStartupValues()

	programArgs := app.ParseProgramArgs()
	if programArgs.HaInit { // runs before the database exists, e.g. as init container of MariaDB
		internal.AssertNoError(ha.Init(ctx, cfg))
		slog.Info("HA init complete", "role", cfg.Ha.Role, "dataDir", cfg.Ha.DataDir)
		return
	}

	dbEncryptedSerializer := app.NewGormEncryptedStringSerializer(cfg.Database.EncryptionPassphrase)
	schema.RegisterSerializer("encstr", dbEncryptedSerializer)
	rawDb, err := adapters.NewDatabase(cfg.Database)
	// HA parties start before their Galera member is synced (first join can take minutes), so wait for it
	for deadline := time.Now().Add(cfg.Advanced.StartupTimeout); err != nil && cfg.Ha.Enabled() &&
		time.Now().Before(deadline); rawDb, err = adapters.NewDatabase(cfg.Database) {
		slog.Warn("database not available yet, retrying", "error", err)
		time.Sleep(5 * time.Second)
	}
	internal.AssertNoError(err)

	database, err := adapters.NewSqlRepository(rawDb, cfg)
	internal.AssertNoError(err)

	if programArgs.HaExportCa != "" {
		internal.AssertNoError(ha.ExportCa(ctx, database, programArgs.HaExportCa))
		slog.Info("HA cluster CA exported", "dir", programArgs.HaExportCa)
		return
	}
	if programArgs.HaImport != "" {
		internal.AssertNoError(ha.ImportStandalone(cfg, rawDb, programArgs.HaImport))
		return
	}

	wireGuard, err := wireguard.NewControllerManager(cfg)
	internal.AssertNoError(err)

	mailer := adapters.NewSmtpMailRepo(cfg.Mail)

	metricsServer := adapters.NewMetricsServer(cfg)

	cfgFileSystem, err := adapters.NewFileSystemRepository(cfg.Advanced.ConfigStoragePath)
	internal.AssertNoError(err)

	shouldExit, err := app.HandleProgramArgs(rawDb, programArgs)
	switch {
	case shouldExit && err == nil:
		return
	case shouldExit:
		slog.Error("Failed to process program args", "error", err)
		os.Exit(1)
	default:
		internal.AssertNoError(err)
	}

	queueSize := 100
	eventBus := evbus.New(queueSize)

	auditManager := audit.NewManager(database)

	auditRecorder, err := audit.NewAuditRecorder(cfg, eventBus, database)
	internal.AssertNoError(err)
	auditRecorder.StartBackgroundJobs(ctx)

	userManager, err := users.NewUserManager(cfg, eventBus, database, database, database)
	internal.AssertNoError(err)
	if !cfg.Ha.IsNode() { // LDAP sync runs on the orchestrator only
		userManager.StartBackgroundJobs(ctx)
	}

	authenticator, err := auth.NewAuthenticator(&cfg.Auth, cfg.Web.ExternalUrl, cfg.Web.BasePath, eventBus, userManager)
	internal.AssertNoError(err)
	authenticator.StartBackgroundJobs(ctx)

	webAuthn, err := auth.NewWebAuthnAuthenticator(cfg, eventBus, userManager)
	internal.AssertNoError(err)

	wireGuardManager, err := wireguard.NewWireGuardManager(cfg, eventBus, wireGuard, database)
	internal.AssertNoError(err)
	if !cfg.Ha.IsNode() { // peer expiry runs on the orchestrator only
		wireGuardManager.StartBackgroundJobs(ctx)
	}

	policyController := policyroute.NewController(cfg)
	routingManager := routing.NewManager(cfg, eventBus, database, wireGuardManager, policyController)
	wireGuardManager.SetPeerValidator(routingManager.ValidatePeer)

	transportManager := transport.NewManager(database, cfg.Ha.NodeId, cfg.Ha.DataDir)

	haManager := ha.NewManager(cfg, database, wireGuardManager)
	haManager.SetMeshReader(policyController.MeshHandshakes)
	if cfg.Ha.Enabled() {
		metricsServer.SetClusterHealth(haManager.Health)
	}
	if cfg.Statistics.ListeningAddress != "" {
		haManager.SetStatsSink(metricsServer)
	}
	haManager.StartBackgroundJobs(ctx)
	if cfg.Ha.IsNode() {
		go wireguard.NewHaReconciler(wireGuardManager).Run(ctx, cfg.Ha.ReconcileInterval)
	}

	statisticsCollector, err := wireguard.NewStatisticsCollector(cfg, eventBus, database, wireGuard, metricsServer)
	internal.AssertNoError(err)
	if cfg.Ha.IsNode() { // each peer's statistics are written by the node it is located on
		statisticsCollector.SetOwner(routingManager)
		statisticsCollector.SetEndpointResolver(transportManager.Resolve)
	}
	// the orchestrator has no kernel state: the nodes write the statuses and Galera replicates them
	if !cfg.Ha.IsOrchestrator() {
		statisticsCollector.StartBackgroundJobs(ctx)
	}

	cfgFileManager, err := configfile.NewConfigFileManager(cfg, eventBus, database, database, cfgFileSystem)
	internal.AssertNoError(err)

	mailManager, err := mail.NewMailManager(cfg, eventBus, mailer, cfgFileManager, database, database)
	internal.AssertNoError(err)

	routeManager, err := route.NewRouteManager(cfg, eventBus, database, wireGuard)
	internal.AssertNoError(err)
	routeManager.StartBackgroundJobs(ctx)

	webhookManager, err := webhooks.NewManager(cfg, eventBus)
	internal.AssertNoError(err)
	webhookManager.StartBackgroundJobs(ctx)

	err = app.Initialize(ctx, cfg, wireGuardManager, userManager)
	internal.AssertNoError(err)

	if cfg.Ha.IsNode() { // the mesh and the location loop exist only on nodes
		go transportManager.Run(ctx, cfg.Ha.ReconcileInterval)
		routingManager.SetEndpointResolver(transportManager.Resolve)
		routingManager.SetMeshKey(haManager.MeshPrivateKey())
		go routingManager.RunLocation(ctx)
	}
	if !cfg.Ha.IsOrchestrator() { // the orchestrator never touches the kernel, it only serves the API
		go routingManager.Run(ctx, cfg.Ha.ReconcileInterval)
	}
	if !cfg.Ha.IsNode() { // nodes never write the shared DB; the coordinator migrates for them
		go routingManager.RunExitMigration(ctx, time.Minute)
	}

	validatorManager := validator.New()

	// region API v0 (SPA frontend)

	apiV0Session := handlersV0.NewSessionWrapper(cfg)
	apiV0Auth := handlersV0.NewAuthenticationHandler(authenticator, apiV0Session)

	apiV0BackendUsers := backendV0.NewUserService(cfg, userManager, wireGuardManager)
	apiV0BackendInterfaces := backendV0.NewInterfaceService(cfg, wireGuardManager, cfgFileManager)
	apiV0BackendPeers := backendV0.NewPeerService(cfg, wireGuardManager, cfgFileManager, mailManager)

	apiV0EndpointAuth := handlersV0.NewAuthEndpoint(cfg, apiV0Auth, apiV0Session, validatorManager, authenticator,
		webAuthn)
	apiV0EndpointAudit := handlersV0.NewAuditEndpoint(cfg, apiV0Auth, auditManager)
	apiV0EndpointUsers := handlersV0.NewUserEndpoint(cfg, apiV0Auth, validatorManager, apiV0BackendUsers)
	apiV0EndpointInterfaces := handlersV0.NewInterfaceEndpoint(cfg, apiV0Auth, validatorManager, apiV0BackendInterfaces)
	apiV0EndpointPeers := handlersV0.NewPeerEndpoint(cfg, apiV0Auth, validatorManager, apiV0BackendPeers)
	apiV0EndpointConfig := handlersV0.NewConfigEndpoint(cfg, apiV0Auth, wireGuard)
	apiV0EndpointTest := handlersV0.NewTestEndpoint(apiV0Auth)
	apiV0EndpointWebsocket := handlersV0.NewWebsocketEndpoint(cfg, apiV0Auth, eventBus, apiV0BackendPeers)
	apiV0EndpointWebsocket.StartBackgroundJobs(ctx)
	apiV0EndpointHa := handlersV0.NewHaEndpoint(cfg, apiV0Auth, haManager)
	apiV0EndpointRouting := handlersV0.NewRoutingEndpoint(apiV0Auth, routingManager)
	apiV0EndpointRealms := handlersV0.NewRealmEndpoint(apiV0Auth, wireGuardManager)
	apiV0EndpointRequests := handlersV0.NewPeerRequestEndpoint(apiV0Auth, wireGuardManager)

	apiFrontend := handlersV0.NewRestApi(apiV0Session,
		apiV0EndpointAuth,
		apiV0EndpointAudit,
		apiV0EndpointUsers,
		apiV0EndpointInterfaces,
		apiV0EndpointPeers,
		apiV0EndpointConfig,
		apiV0EndpointTest,
		apiV0EndpointWebsocket,
		apiV0EndpointHa,
		apiV0EndpointRouting,
		apiV0EndpointRealms,
		apiV0EndpointRequests,
	)

	// endregion API v0 (SPA frontend)

	// region API v1 (User REST API)

	apiV1Auth := handlersV1.NewAuthenticationHandler(authenticator, userManager)
	apiV1BackendUsers := backendV1.NewUserService(cfg, userManager)
	apiV1BackendPeers := backendV1.NewPeerService(cfg, wireGuardManager, userManager)
	apiV1BackendInterfaces := backendV1.NewInterfaceService(cfg, wireGuardManager)
	apiV1BackendProvisioning := backendV1.NewProvisioningService(cfg, userManager, wireGuardManager, cfgFileManager)
	apiV1BackendMetrics := backendV1.NewMetricsService(cfg, database, userManager, wireGuardManager)

	apiV1EndpointUsers := handlersV1.NewUserEndpoint(apiV1Auth, validatorManager, apiV1BackendUsers)
	apiV1EndpointPeers := handlersV1.NewPeerEndpoint(apiV1Auth, validatorManager, apiV1BackendPeers)
	apiV1EndpointInterfaces := handlersV1.NewInterfaceEndpoint(apiV1Auth, validatorManager, apiV1BackendInterfaces)
	apiV1EndpointProvisioning := handlersV1.NewProvisioningEndpoint(apiV1Auth, validatorManager,
		apiV1BackendProvisioning)
	apiV1EndpointMetrics := handlersV1.NewMetricsEndpoint(apiV1Auth, validatorManager, apiV1BackendMetrics)
	apiV1EndpointHa := handlersV1.NewHaEndpoint(cfg, apiV1Auth, haManager)
	apiV1EndpointClient := handlersV1.NewClientEndpoint(cfg, haManager)

	apiV1 := handlersV1.NewRestApi(
		apiV1EndpointUsers,
		apiV1EndpointPeers,
		apiV1EndpointInterfaces,
		apiV1EndpointProvisioning,
		apiV1EndpointMetrics,
		apiV1EndpointHa,
		apiV1EndpointClient,
	)

	// endregion API v1 (User REST API)

	webSrv, err := core.NewServer(cfg, apiFrontend, apiV1)
	internal.AssertNoError(err)

	if cfg.Statistics.ListeningAddress != "" { // net/http would listen on port 80
		go metricsServer.Run(ctx)
	}
	go webSrv.Run(ctx, cfg.Web.ListeningAddress)

	slog.Info("Application startup complete")

	// wait until context gets cancelled
	<-ctx.Done()

	slog.Info("Stopping WireGuard Portal")

	time.Sleep(5 * time.Second) // wait for (most) goroutines to finish gracefully

	slog.Info("Stopped WireGuard Portal")
}

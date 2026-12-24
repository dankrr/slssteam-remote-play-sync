-- Regression tests for Remote Play Sync Phase 1-3 cleanup, isolation, and cross-plugin FFI coexistence.
local ffi = require("ffi")
local bit = require("bit")

ffi.cdef[[
int usleep(unsigned int microseconds);
int mkdir(const char *pathname, uint32_t mode);
int chmod(const char *pathname, uint32_t mode);
]]

local pluginPath = assert(arg[1], "expected path to remote_play_sync.lua")
local tmpDir = assert(arg[2], "expected temporary fixture directory")
local hollowDesktopDir = arg[3] -- optional path to hollow-desktop-clean/scripts/hollowdesktop

local DESKTOP_ID = "10112233445566778899aabbccddeeff"
local DECK_ID    = "f0eeddccbbaa99887766554433221100"
local PSK_HEX    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

local nextPort = 43000 + (os.time() % 3000)
local function allocPort()
    local p = nextPort
    nextPort = nextPort + 1
    return p
end

local function writeFile(path, text, mode)
    local f = assert(io.open(path, "wb"))
    assert(f:write(text))
    f:close()
    if mode then
        assert(ffi.C.chmod(path, mode) == 0)
    end
end

local subIdx = 0
local function runSubprocess(luaCode, envPrefix)
    subIdx = subIdx + 1
    local scriptPath = string.format("%s/sub_%d.lua", tmpDir, subIdx)
    writeFile(scriptPath, luaCode)
    local cmd = string.format("%s luajit %q", envPrefix or "", scriptPath)
    local rc = os.execute(cmd)
    return rc == 0 or rc == true
end

local function createStockPeer(opts)
    local env = setmetatable({}, { __index = _G })
    env.REMOTE_PLAY_SYNC_TEST_MODE = true
    env.REMOTE_PLAY_SYNC_CONFIG = opts.config
    env.REMOTE_PLAY_SYNC_SOURCE = function() return {}, "empty" end
    local warnings = {}
    env.log = {
        info = function() end,
        warn = function(msg) warnings[#warnings + 1] = tostring(msg) end,
    }
    local localApps = opts.localApps or { 440 }
    local localPackageApps = opts.localPackageApps or {}
    local subscribedMap = opts.subscribedApps or { [620] = true }
    local effectiveList = nil
    local callbacks = {}
    local loggedOn = (opts.loggedOn == nil) and true or opts.loggedOn
    local clientUser = { loggedOn = function() return loggedOn end }
    local userObj = {
        getClientUser = function() return clientUser end,
        isSubscribed = function(_, appId) return subscribedMap[appId] == true end,
    }
    env.SLS = {
        config = {
            getIntList = function(_, key)
                if key == "AdditionalPackageApps" then
                    return localPackageApps
                end
                assert(key == "AdditionalApps")
                return localApps
            end,
            getAdditionalApps = function() return effectiveList or localApps end,
            setAdditionalApps = function(_, apps, clear)
                assert(clear == false)
                effectiveList = apps
            end,
        },
        steamEngine = (not opts.deferSteamEngine) and {
            getUser = function(_, idx)
                assert(idx == 0)
                return userObj
            end,
        } or nil,
        registerCallback = function(name, cb)
            callbacks[name] = callbacks[name] or {}
            callbacks[name][#callbacks[name] + 1] = cb
        end,
    }
    if opts.source then
        env.REMOTE_PLAY_SYNC_SOURCE = opts.source
    end
    local chunk = assert(loadfile(pluginPath))
    setfenv(chunk, env)
    chunk()
    if not opts.allowInactive then
        assert(env.RemotePlaySync and env.RemotePlaySync.active,
            "peer failed to activate: " .. tostring(env.RemotePlaySync and env.RemotePlaySync.capabilities and env.RemotePlaySync.capabilities.reason))
    end
    return {
        env = env,
        R = env.RemotePlaySync,
        warnings = warnings,
        callbacks = callbacks,
        subscribedMap = subscribedMap,
        getEffective = function() return effectiveList end,
        setLoggedOn = function(v) loggedOn = v end,
        fire = function(name)
            for _, cb in ipairs(callbacks[name] or {}) do cb() end
        end,
        stop = function()
            if env.RemotePlaySync and env.RemotePlaySync.test and env.RemotePlaySync.test.stop then
                env.RemotePlaySync.test.stop()
            end
        end,
    }
end

-- 1. Cross-plugin LuaJIT FFI cdef coexistence (both load orders)
local function testFfiCoexistence()
    local cfgPath = tmpDir .. "/ffi_peer.conf"
    local pA, pB = allocPort(), allocPort()
    writeFile(cfgPath, string.format(
        "MODE=auto\nDEVICE_ID=%s\nPEER_ID=%s\nBIND_HOST=127.0.0.1\nBIND_PORT=%d\nPEER_HOST=127.0.0.1\nPEER_PORT=%d\nPSK_HEX=%s\nTICK_MS=20\n",
        DESKTOP_ID, DECK_ID, pA, pB, PSK_HEX
    ), tonumber("600", 8))

    local steamLua = hollowDesktopDir and (hollowDesktopDir .. "/steam.lua") or nil
    local transportLua = hollowDesktopDir and (hollowDesktopDir .. "/transport.lua") or nil

    local function buildLoaderCode(rpsFirst)
        local hdLoad
        if steamLua and transportLua then
            hdLoad = string.format([[
local ffi = require("ffi")
local s = dofile(%q)
local t = dofile(%q)
local stx = ffi.new("struct HollowStatx[1]")
assert(ffi.C.statx(-100, %q, 0, 0x200, stx) == 0)
local tcp, err = t.loopback_tcp(%d)
assert(tcp or err, err)
if tcp then tcp:poll(); tcp:close() end
]], steamLua, transportLua, cfgPath, pA)
        else
            hdLoad = string.format([[
local ffi = require("ffi")
ffi.cdef[=[
struct HollowStatx { uint8_t pad[256]; };
struct hollow_pollfd { int fd; short events, revents; };
typedef unsigned int socklen_t;
int statx(int, const char *, int, unsigned int, struct HollowStatx *);
int poll(struct hollow_pollfd *, unsigned long, int);
int connect(int, const void *, socklen_t);
]=]
local stx = ffi.new("struct HollowStatx[1]")
assert(ffi.C.statx(-100, %q, 0, 0x200, stx) == 0)
local pfd = ffi.new("struct hollow_pollfd[1]")
pfd[0].fd = -1; pfd[0].events = 1
assert(ffi.C.poll(pfd, 1, 0) >= 0)
]], cfgPath)
        end

        local rpsLoad = string.format([[
REMOTE_PLAY_SYNC_TEST_MODE = true
REMOTE_PLAY_SYNC_SOURCE = function() return {}, "empty" end
log = { info = function() end, warn = function() end }
SLS = {
  config = { getIntList = function() return {440} end, getAdditionalApps = function() return {440} end, setAdditionalApps = function() end },
  registerCallback = function() end,
}
dofile(%q)
local info, err = RemotePlaySync.test.loadConfigFile(%q)
assert(info ~= nil, tostring(err))
if RemotePlaySync._currentBackend and RemotePlaySync._currentBackend.stepOpportunistic then
  RemotePlaySync._currentBackend.stepOpportunistic(true)
end
RemotePlaySync.test.stop()
]], pluginPath, cfgPath)

        if rpsFirst then
            return rpsLoad .. "\n" .. hdLoad
        else
            return hdLoad .. "\n" .. rpsLoad
        end
    end

    local envPrefix = string.format("SLS_RPS_CONFIG=%q", cfgPath)
    assert(runSubprocess(buildLoaderCode(true), envPrefix), "FFI coexistence failed when RPS loaded first")
    assert(runSubprocess(buildLoaderCode(false), envPrefix), "FFI coexistence failed when HollowDesktop cdefs loaded first")
    print("REGRESSION_FFI_COEXISTENCE: PASS")
end

-- 2. Offline peer throttling: stepOpportunistic(false) must honor tickMs even when pendingSnapshot exists while disconnected
local function testOfflineThrottle()
    local peer = createStockPeer({
        config = {
            MODE = "listen", DEVICE_ID = DESKTOP_ID, PEER_ID = DECK_ID, PSK_HEX = PSK_HEX,
            HOST = "127.0.0.1", PORT = allocPort(), TICK_MS = 500,
        },
    })
    peer.fire("SLSsteam::initialized")
    peer.R.test.publish(true)
    local expired = {deviceAvailable = true, observedAt = -1000000}
    peer.R.remoteLibraries[DECK_ID] = expired
    peer.R._currentBackend.stepOpportunistic(true)
    assert(not expired.deviceAvailable, "full tick must expire a stale peer")
    expired.deviceAvailable = true
    for _ = 1, 20 do peer.R.test.onPacket() end
    assert(expired.deviceAvailable, "immediate offline callbacks should be throttled")
    peer.stop()
    print("REGRESSION_OFFLINE_THROTTLE: PASS")
end

-- 3. listen-failed log throttling
local function testListenFailedThrottle()
    local pBind = allocPort()
    local pPeer = allocPort()
    local peer = createStockPeer({
        deferSteamEngine = true,
        config = {
            MODE = "listen",
            DEVICE_ID = DESKTOP_ID,
            PEER_ID = DECK_ID,
            BIND_HOST = "10.254.254.254",
            BIND_PORT = pBind,
            PEER_HOST = "127.0.0.1",
            PEER_PORT = pPeer,
            PSK_HEX = PSK_HEX,
            TICK_MS = 10,
        },
    })
    -- Simulate SLSsteam::initialized on stock peer where steamEngine is later set
    peer.fire("SLSsteam::initialized")
    for _ = 1, 25 do
        peer.R.test.onPacket()
    end
    peer.stop()
    local warnCount = 0
    for _, w in ipairs(peer.warnings) do
        if w:find("listen%-failed") then warnCount = warnCount + 1 end
    end
    assert(warnCount >= 1 and warnCount <= 2, "expected throttled listen-failed warnings, got " .. tostring(warnCount))
    print("REGRESSION_LISTEN_FAILED_THROTTLE: PASS (warns=" .. warnCount .. ")")
end

-- 4. Idle reconcile must NOT republish when unchanged and already ACKed, and HollowBridge schema remains intact
local function testIdleReconcileAndContract()
    local pA, pB = allocPort(), allocPort()
    local a = createStockPeer({
        config = {
            MODE = "auto", DEVICE_ID = DESKTOP_ID, PEER_ID = DECK_ID,
            BIND_HOST = "127.0.0.1", BIND_PORT = pA,
            PEER_HOST = "127.0.0.1", PEER_PORT = pB,
            PSK_HEX = PSK_HEX, TICK_MS = 10,
        },
        localApps = { 440 },
    })
    local b = createStockPeer({
        config = {
            MODE = "auto", DEVICE_ID = DECK_ID, PEER_ID = DESKTOP_ID,
            BIND_HOST = "127.0.0.1", BIND_PORT = pB,
            PEER_HOST = "127.0.0.1", PEER_PORT = pA,
            PSK_HEX = PSK_HEX, TICK_MS = 10,
        },
        localApps = { 570 },
    })
    a.fire("SLSsteam::initialized")
    b.fire("SLSsteam::initialized")

    for _ = 1, 200 do
        a.R.test.onPacket()
        b.R.test.onPacket()
        if a.R.snapshotsAcked >= 1 and b.R.snapshotsAcked >= 1 then break end
        ffi.C.usleep(5000)
    end
    assert(a.R.snapshotsAcked >= 1 and b.R.snapshotsAcked >= 1, "initial sync did not ACK")

    -- Verify HollowBridge contract schema on R.remoteLibraries
    local lib = a.R.remoteLibraries[DECK_ID]
    assert(type(lib) == "table", "missing remoteLibraries[DECK_ID]")
    assert(type(lib.session) == "number" and type(lib.generation) == "number", "missing session/generation")
    assert(type(lib.additionalAppIds) == "table" and lib.additionalAppIds[1] == 570, "missing additionalAppIds")
    assert(type(a.R.snapshotsApplied) == "number" and a.R.snapshotsApplied >= 1, "missing snapshotsApplied")

    -- Trigger reconcile directly via backend upvalue or 5.1s tick window
    -- A quiet library can be older than the idle timeout on a live connection.
    lib.observedAt = lib.observedAt - 301000
    local basePublished = a.R.snapshotsPublished
    -- Advance > 5.05s while pumping packets so reconcile timer fires once
    for _ = 1, 105 do
        ffi.C.usleep(50000)
        a.R.test.onPacket()
        b.R.test.onPacket()
    end
    assert(lib.deviceAvailable, "live peer marked unavailable because its snapshot was unchanged")
    local deltaPublished = a.R.snapshotsPublished - basePublished
    a.stop()
    b.stop()
    assert(deltaPublished == 0, "expected 0 redundant idle publishes over 5.2s, got " .. tostring(deltaPublished))
    print("REGRESSION_IDLE_RECONCILE_AND_CONTRACT: PASS")
end

-- 5. No module-level HMAC key cache retained in heap, and clean repeated init/stop lifecycle
local function testNoSensitiveHmacCacheAndReload()
    local f = assert(io.open(pluginPath, "rb"))
    local src = f:read("*a")
    f:close()
    assert(not src:find("hmacPadCache", 1, true), "unexpected module-level hmacPadCache retaining key material")

    local pA, pB = allocPort(), allocPort()
    for cycle = 1, 3 do
        local a = createStockPeer({
            config = {
                MODE = "auto", DEVICE_ID = DESKTOP_ID, PEER_ID = DECK_ID,
                BIND_HOST = "127.0.0.1", BIND_PORT = pA,
                PEER_HOST = "127.0.0.1", PEER_PORT = pB,
                PSK_HEX = PSK_HEX, TICK_MS = 10,
            },
            localApps = { 440 },
        })
        a.fire("SLSsteam::initialized")
        a.R.test.onPacket()
        a.fire("SLSsteam::luaReload")
        assert(not a.R.active, "cycle " .. cycle .. " failed to deactivate on luaReload")
        assert(a.R._stopActiveBackend == nil, "cycle " .. cycle .. " leaked stop hook")
    end
    print("REGRESSION_NO_HMAC_CACHE_AND_RELOAD: PASS")
end

-- Stock Lua hot reload retains the old V3 declaration with an opaque tail.
local function testLegacyScannerReload()
    local path = tmpDir .. "/steamapps"
    assert(ffi.C.mkdir(path, 448) == 0)
    writeFile(path .. "/libraryfolders.vdf", '"libraryfolders" {}')
    assert(runSubprocess(string.format([[
local ffi = require("ffi")
ffi.cdef[=[
struct sls_rps_statx { uint8_t opaque[256]; };
int statx(int, const char *, int, unsigned int, struct sls_rps_statx *);
]=]
__SLS_RPS_FFI_V3 = true
REMOTE_PLAY_SYNC_TEST_MODE = true
REMOTE_PLAY_SYNC_TEST_BACKEND = {
    settings = {steamRoot = %q},
    capabilities = function() return {available=false} end,
    publish = function() return true end,
}
dofile(%q)
RemotePlaySync.test.advanceSource(0)
assert(RemotePlaySync.sourceAvailable)
]], tmpDir, pluginPath)))
    print("REGRESSION_LEGACY_SCANNER_RELOAD: PASS")
end

-- Symmetric local + remote ownership protection, AdditionalPackageApps preservation,
-- and localEntries ownership classification.
local function testSymmetricOwnershipAndPackageApps()
    local pA, pB = allocPort(), allocPort()
    -- Local AdditionalApps has:
    --   394360 (owned Steam game, isSubscribed == true)
    --   270880 (Steam Families shared game, isSubscribed == true)
    --   851850 (unowned AdditionalApps entry, isSubscribed == false)
    -- Local AdditionalPackageApps has:
    --   268910 (Hollow package-0 app; even if isSubscribed mock returned true, package apps must NOT be filtered)
    local peer = createStockPeer({
        config = {
            MODE = "auto", DEVICE_ID = DESKTOP_ID, PEER_ID = DECK_ID,
            BIND_HOST = "127.0.0.1", BIND_PORT = pA,
            PEER_HOST = "127.0.0.1", PEER_PORT = pB,
            PSK_HEX = PSK_HEX, TICK_MS = 10,
        },
        localApps = { 394360, 270880, 851850 },
        localPackageApps = { 268910 },
        subscribedApps = { [394360] = true, [270880] = true, [281990] = true, [268910] = true },
        source = function()
            return {
                [394360] = { appid = 394360, name = "Hearts of Iron IV", installed = true, ownership = "unknown", streamable = "unknown" },
                [270880] = { appid = 270880, name = "American Truck Simulator", installed = true, ownership = "unknown", streamable = "unknown" },
                [268910] = { appid = 268910, name = "Cuphead", installed = true, ownership = "unknown", streamable = "unknown" },
            }, "ready"
        end,
    })
    peer.fire("SLSsteam::initialized")
    -- Local owned (394360) and Steam Families (270880) must be excluded from effective AND published localApps;
    -- AdditionalPackageApps (268910) and unowned (851850) must remain.
    local eff = peer.getEffective()
    assert(eff ~= nil, "expected setAdditionalApps to protect local subscribed entries even before remote sync")
    assert(table.concat(eff, ",") == "268910,851850", "unexpected local effective list: " .. table.concat(eff, ","))
    assert(peer.R.localOwnershipProtectedCount == 2, "expected 2 local protected apps")
    assert(peer.R.remoteOwnershipProtectedCount == 0)
    assert(peer.R.ownershipProtectedCount == 2)
    assert(peer.R.localApps[394360] == nil and peer.R.localApps[270880] == nil,
        "owned/family local apps must not be published in additionalAppIds")
    assert(peer.R.localApps[268910] == true and peer.R.localApps[851850] == true,
        "AdditionalPackageApps and unowned AdditionalApps must be published")
    -- Verify R.localEntries ownership metadata
    assert(peer.R.localEntries[394360] and peer.R.localEntries[394360].ownership == "subscribed")
    assert(peer.R.localEntries[270880] and peer.R.localEntries[270880].ownership == "subscribed")
    assert(peer.R.localEntries[268910] and peer.R.localEntries[268910].ownership == "additional")

    -- Remote snapshot with a Steam Families app (281990) and an unowned app (598980)
    local okApply = peer.R.test.acceptSnapshot({
        origin = DECK_ID,
        session = 100,
        generation = 1,
        appIds = { 281990, 598980 },
        titles = {},
        tombstones = {},
        installedIds = {},
        entries = {},
    })
    assert(okApply, "remote snapshot apply failed")
    eff = peer.getEffective()
    assert(table.concat(eff, ",") == "268910,598980,851850",
        "expected symmetric protection across local+remote: " .. table.concat(eff, ","))
    assert(peer.R.localOwnershipProtectedCount == 2)
    assert(peer.R.remoteOwnershipProtectedCount == 1)
    assert(peer.R.ownershipProtectedCount == 3)

    -- Mid-session purchase / new Steam Families grant for 851850: refresh must protect it
    peer.subscribedMap[851850] = true
    peer.R.test.backend.refreshStockEffective()
    peer.R.test.publish(false)
    eff = peer.getEffective()
    assert(table.concat(eff, ",") == "268910,598980",
        "mid-session subscription must protect local app: " .. table.concat(eff, ","))
    assert(peer.R.localOwnershipProtectedCount == 3)
    assert(peer.R.localApps[851850] == nil, "newly subscribed app must be dropped from published additionalAppIds")
    peer.stop()
    print("REGRESSION_SYMMETRIC_OWNERSHIP_AND_PACKAGE_APPS: PASS")
end

local failures = 0
for _, item in ipairs({
    { "REGRESSION_LEGACY_SCANNER_RELOAD", testLegacyScannerReload },
    { "REGRESSION_FFI_COEXISTENCE", testFfiCoexistence },
    { "REGRESSION_OFFLINE_THROTTLE", testOfflineThrottle },
    { "REGRESSION_LISTEN_FAILED_THROTTLE", testListenFailedThrottle },
    { "REGRESSION_IDLE_RECONCILE_AND_CONTRACT", testIdleReconcileAndContract },
    { "REGRESSION_NO_HMAC_CACHE_AND_RELOAD", testNoSensitiveHmacCacheAndReload },
    { "REGRESSION_SYMMETRIC_OWNERSHIP_AND_PACKAGE_APPS", testSymmetricOwnershipAndPackageApps },
}) do
    local ok, err = pcall(item[2])
    if not ok then
        failures = failures + 1
        io.stderr:write(item[1] .. ": FAIL -> " .. tostring(err) .. "\n")
    end
end
assert(failures == 0, "cleanup regression failures=" .. failures)
print("ALL_CLEANUP_REGRESSION_TESTS_PASS")

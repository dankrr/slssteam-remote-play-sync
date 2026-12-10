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
    local effectiveList = nil
    local callbacks = {}
    local loggedOn = true
    local clientUser = { loggedOn = function() return loggedOn end }
    local userObj = {
        getClientUser = function() return clientUser end,
        isSubscribed = function(_, appId) return appId == 620 end,
    }
    env.SLS = {
        config = {
            getIntList = function(_, key)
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
    local pBind = allocPort()
    local pDead = allocPort()
    local peer = createStockPeer({
        config = {
            MODE = "auto",
            DEVICE_ID = DESKTOP_ID,
            PEER_ID = DECK_ID,
            BIND_HOST = "127.0.0.1",
            BIND_PORT = pBind,
            PEER_HOST = "127.0.0.1",
            PEER_PORT = pDead,
            PSK_HEX = PSK_HEX,
            TICK_MS = 500,
        },
    })
    peer.fire("SLSsteam::initialized")
    peer.R.test.publish(true) -- queues pendingSnapshot while offline
    -- First immediate step after publish runs once; subsequent rapid calls within 500ms must be throttled
    peer.R.test.onPacket()
    local startCount = 0
    local origAdvance = peer.R.test.advanceSource
    local calls = 0
    local origStep = peer.R._currentBackend.stepOpportunistic
    -- Wrap backend.capabilities/now behavior indirectly by measuring elapsed CPU/publish or wrapping now/tick:
    -- Better: measure how many times SLS.config:getAdditionalApps or source discovery is entered, OR time 20 calls.
    -- Even cleaner: hook env.SLS.config.getIntList? No, tick() calls advanceSource() -> publish() only on 5s.
    -- Hook R.test.backend.stepOpportunistic? Wait: test directly checks R.snapshotsPublished after publish(false) & timing
    -- Actually wrap os/debug? No: check if tickMs throttle runs by setting TICK_MS=500 and calling onPacket() 5000 times:
    -- If throttled, 5000 calls take < 5ms; if unthrottled (running poll/connect/statx every call), 5000 calls hit sockets/syscalls.
    -- Better deterministic check: inspect whether R._currentBackend.stepOpportunistic skips tick() via wrapping R.test.advanceSource?
    -- advanceSource is an upvalue in createPeerBackend, so check connect() retries or time/fd!
    -- Wait: let's inject a counter via debug.sethook on tick() or test via debug.getupvalue in test mode!
    local tickFn
    local _, upv = debug.getupvalue(peer.R._currentBackend.stepOpportunistic, 7)
    for i = 1, 15 do
        local name, val = debug.getupvalue(peer.R._currentBackend.stepOpportunistic, i)
        if name == "tick" and type(val) == "function" then
            tickFn = val
            break
        end
    end
    assert(tickFn, "expected tick upvalue")
    local tickCalls = 0
    local wrapped = function()
        tickCalls = tickCalls + 1
        return tickFn()
    end
    for i = 1, 15 do
        local name = debug.getupvalue(peer.R._currentBackend.stepOpportunistic, i)
        if name == "tick" then
            debug.setupvalue(peer.R._currentBackend.stepOpportunistic, i, wrapped)
            break
        end
    end

    for _ = 1, 20 do
        peer.R.test.onPacket()
    end
    peer.stop()
    assert(tickCalls <= 1, "expected offline pendingSnapshot to remain throttled (tickCalls=" .. tostring(tickCalls) .. ")")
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
    local basePublished = a.R.snapshotsPublished
    -- Advance > 5.05s while pumping packets so reconcile timer fires once
    for _ = 1, 105 do
        ffi.C.usleep(50000)
        a.R.test.onPacket()
        b.R.test.onPacket()
    end
    local deltaPublished = a.R.snapshotsPublished - basePublished
    a.stop()
    b.stop()
    assert(deltaPublished == 0, "expected 0 redundant idle publishes over 5.2s, got " .. tostring(deltaPublished))
    print("REGRESSION_IDLE_RECONCILE_AND_CONTRACT: PASS")
end

local failures = 0
for _, item in ipairs({
    { "REGRESSION_FFI_COEXISTENCE", testFfiCoexistence },
    { "REGRESSION_OFFLINE_THROTTLE", testOfflineThrottle },
    { "REGRESSION_LISTEN_FAILED_THROTTLE", testListenFailedThrottle },
    { "REGRESSION_IDLE_RECONCILE_AND_CONTRACT", testIdleReconcileAndContract },
}) do
    local ok, err = pcall(item[2])
    if not ok then
        failures = failures + 1
        io.stderr:write(item[1] .. ": FAIL -> " .. tostring(err) .. "\n")
    end
end
assert(failures == 0, "cleanup regression failures=" .. failures)
print("ALL_CLEANUP_REGRESSION_TESTS_PASS")

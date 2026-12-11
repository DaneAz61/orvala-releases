import AppKit
import Foundation
import CryptoKit
import ApplicationServices
import Darwin

guard CommandLine.arguments.count == 3 else { exit(2) }
let target = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true).standardizedFileURL
let log = CommandLine.arguments[2]
guard let bundle = Bundle(url: target), let binary = bundle.executableURL, let identifier = bundle.bundleIdentifier else {
    print("NORMAL_BUNDLE_METADATA_FAILED"); exit(2)
}
let args = ["--verbose", "--max-fps", "60", "--log-file", log]
let clean = ProcessInfo.processInfo.environment
func pump(_ seconds: TimeInterval) {
    let deadline = Date().addingTimeInterval(seconds)
    while Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.05)) }
}
func sameFile(_ a: URL?, _ b: URL) -> Bool {
    guard let a = a,
          let first = try? FileManager.default.attributesOfItem(atPath: a.resolvingSymlinksInPath().path),
          let second = try? FileManager.default.attributesOfItem(atPath: b.resolvingSymlinksInPath().path),
          let ino = first[.systemFileNumber] as? NSNumber, let dev = first[.systemNumber] as? NSNumber,
          let ino2 = second[.systemFileNumber] as? NSNumber, let dev2 = second[.systemNumber] as? NSNumber else { return false }
    return ino == ino2 && dev == dev2
}
func matches(_ app: NSRunningApplication) -> Bool {
    guard app.bundleIdentifier == identifier && !app.isTerminated else {return false}
    if sameFile(app.bundleURL,target) || sameFile(app.executableURL,binary) {return true}
    guard let url=app.executableURL,let observed=try? Data(contentsOf:url,options:.mappedIfSafe),
          let source=try? Data(contentsOf:binary,options:.mappedIfSafe) else{return false}
    return SHA256.hash(data:observed)==SHA256.hash(data:source)
}
func registered(_ seconds: TimeInterval) -> NSRunningApplication? {
    let deadline = Date().addingTimeInterval(seconds)
    repeat {
        if let app = NSRunningApplication.runningApplications(withBundleIdentifier: identifier).first(where: matches) { return app }
        pump(0.1)
    } while Date() < deadline
    return nil
}
func launchProcess(_ url:URL, _ arguments:[String]) throws -> Process {
    let p=Process(); p.executableURL=url; p.arguments=arguments; p.environment=clean
    p.standardOutput=FileHandle.nullDevice; p.standardError=FileHandle.nullDevice
    try p.run(); return p
}
var game:NSRunningApplication?
var reply:NSRunningApplication?
var replied=false
var failure:NSError?
var method="workspace"
let config=NSWorkspace.OpenConfiguration();config.createsNewApplicationInstance=true;config.activates=true
config.arguments=args
NSWorkspace.shared.openApplication(at:target,configuration:config) { application,error in
    reply=application;failure=error as NSError?;replied=true
}
let wait=Date().addingTimeInterval(15)
while !replied && Date()<wait { pump(0.1) }
if let app=reply, matches(app) { game=app }
if game == nil { game=registered(1.0) }
if let error=failure {
    let domain=error.domain.filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0==".") }
    print("WORKSPACE_DIAGNOSTIC domain=\(domain.prefix(50)) code=\(error.code)")
}
if !replied {print("WORKSPACE_STATE callback_timeout")}
else if reply == nil && failure == nil {print("WORKSPACE_STATE missing_application")}
else if let candidate=reply, game==nil {
    print("WORKSPACE_STATE identity_mismatch has_url=\(candidate.bundleURL != nil) bundle_id_match=\(candidate.bundleIdentifier==identifier)")
}
if game == nil {
    method="open"
    do {
        let command=try launchProcess(URL(fileURLWithPath:"/usr/bin/open"),["-n","-a",target.path,"--args"]+args)
        command.waitUntilExit();print("OPEN_DIAGNOSTIC code=\(command.terminationStatus)")
        if command.terminationStatus==0 {game=registered(10)}
    } catch { print("NORMAL_OPEN_FAILED") }
}
var direct:Process?
if game == nil {
    method="bundle-executable"
    do {
        direct=try launchProcess(binary,args)
        let limit=Date().addingTimeInterval(12)
        while Date()<limit && game == nil {
            if let p=direct, let app=NSRunningApplication(processIdentifier:p.processIdentifier), app.isFinishedLaunching, app.bundleIdentifier==identifier { game=app }
            else {pump(0.1)}
        }
    } catch {print("NORMAL_DIRECT_OPEN_FAILED")}
}
guard let app=game else {print("LAUNCH_SERVICES_OPEN_FAILED");exit(3)}
let startup=Date().addingTimeInterval(15)
while !app.isFinishedLaunching && !app.isTerminated && Date()<startup {pump(0.1)}
pump(5)
guard app.isFinishedLaunching && !app.isTerminated else {print("APP_WAS_NOT_RUNNING");exit(4)}
let focused=NSWorkspace.shared.frontmostApplication?.processIdentifier==app.processIdentifier
print("NORMAL_GUI_RUNNING frontmost=\(focused)");print("LAUNCH_METHOD \(method)")
let pid = app.processIdentifier
func kernelState(_ pid: pid_t) -> String {
    if Darwin.kill(pid, 0) == -1 && errno == ESRCH { return "gone" }
    let ps = Process(), output = Pipe()
    ps.executableURL = URL(fileURLWithPath: "/bin/ps")
    ps.arguments = ["-p", String(pid), "-o", "stat="]
    ps.standardOutput = output; ps.standardError = FileHandle.nullDevice
    do { try ps.run(); ps.waitUntilExit() } catch { return "unknown" }
    let state = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        .trimmingCharacters(in: .whitespacesAndNewlines)
    if state.hasPrefix("Z") { return "zombie" }
    if !state.isEmpty { return "alive" }
    return Darwin.kill(pid, 0) == -1 && errno == ESRCH ? "gone" : "unknown"
}
func observe(_ app: NSRunningApplication, _ pid: pid_t, _ seconds: TimeInterval, _ phase: String) -> Bool {
    let deadline = Date().addingTimeInterval(seconds)
    var state = kernelState(pid)
    while state != "gone" && state != "zombie" && Date() < deadline {
        pump(0.5); state = kernelState(pid)
    }
    let inRoster = NSWorkspace.shared.runningApplications.contains { $0.processIdentifier == pid }
    print("QUIT_OBSERVATION phase=\(phase) kernel=\(state) appkit=\(app.isTerminated) roster=\(inRoster)")
    return state == "gone" || state == "zombie"
}
func axValue(_ element: AXUIElement, _ attribute:String) -> CFTypeRef? {
    var value: CFTypeRef?
    return AXUIElementCopyAttributeValue(element, attribute as CFString, &value) == .success ? value : nil
}
func closeWindow() -> Bool {
    guard AXIsProcessTrusted() else { return false }
    let owner = AXUIElementCreateApplication(pid)
    AXUIElementSetMessagingTimeout(owner, 1)
    guard let windows = axValue(owner,kAXWindowsAttribute) as? [AXUIElement] else {return false}
    for window in windows {
        if let item=axValue(window,kAXCloseButtonAttribute), CFGetTypeID(item)==AXUIElementGetTypeID() {
            let button=item as! AXUIElement
            if AXUIElementPerformAction(button,kAXPressAction as CFString) == .success {return true}
        }
    }
    return false
}
func keyQuit() -> Bool {
    guard CGPreflightPostEventAccess(), NSWorkspace.shared.frontmostApplication?.processIdentifier == pid,
          let source = CGEventSource(stateID:.combinedSessionState),
          let down = CGEvent(keyboardEventSource:source,virtualKey:12,keyDown:true),
          let up = CGEvent(keyboardEventSource:source,virtualKey:12,keyDown:false) else {return false}
    down.flags = .maskCommand; up.flags = .maskCommand
    down.postToPid(pid); pump(0.1); up.postToPid(pid)
    return true
}
let requested=app.terminate();print("APPKIT_QUIT_REQUEST \(requested)")
var quitMethod = "appkit"
var gone = observe(app,pid,25,quitMethod)
if !gone {
    let sent=closeWindow();print("QUIT_ACTION window-close=\(sent)")
    if sent {quitMethod="window-close"; gone=observe(app,pid,12,quitMethod)}
}
if !gone {
    let sent=keyQuit();print("QUIT_ACTION command-q=\(sent)")
    if sent {quitMethod="command-q";gone=observe(app,pid,12,quitMethod)}
}
if !gone {
    let config=NSWorkspace.OpenConfiguration()
    var control:NSRunningApplication?, completed=false
    NSWorkspace.shared.openApplication(at:URL(fileURLWithPath:"/System/Applications/Calculator.app"),configuration:config) { candidate,_ in
        control=candidate;completed=true
    }
    let limit=Date().addingTimeInterval(6)
    while !completed && Date()<limit {pump(0.1)}
    if let control=control, control.bundleIdentifier=="com.apple.calculator" {
        pump(2);_ = control.terminate();_ = observe(control,control.processIdentifier,8,"control")
    }
    print("NORMAL_QUIT_TIMED_OUT");exit(6)
}
if let p=direct {p.waitUntilExit();guard p.terminationReason == .exit && p.terminationStatus==0 else {print("NORMAL_TERMINATION_FAILED");exit(7)}}
print("QUIT_METHOD \(quitMethod)")
print("NORMAL_GUI_QUIT_CONFIRMED")

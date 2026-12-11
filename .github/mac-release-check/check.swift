import AppKit
import Foundation

guard CommandLine.arguments.count == 3 else { exit(2) }
let target = URL(fileURLWithPath: CommandLine.arguments[1])
let engineLog = CommandLine.arguments[2]
let config = NSWorkspace.OpenConfiguration()
config.createsNewApplicationInstance = true
config.activates = true
config.arguments = ["--verbose", "--max-fps", "60", "--log-file", engineLog]
config.environment = ProcessInfo.processInfo.environment.filter { ["HOME", "TMPDIR", "PATH", "LANG", "LC_ALL", "USER"].contains($0.key) }
var game: NSRunningApplication?
var failed = false
NSWorkspace.shared.openApplication(at: target, configuration: config) { application, error in
    game = application
    failed = error != nil
}
func pump(_ seconds: TimeInterval) {
    let deadline = Date().addingTimeInterval(seconds)
    while Date() < deadline {
        RunLoop.current.run(until: Date().addingTimeInterval(0.05))
    }
}
let launchDeadline = Date().addingTimeInterval(25)
while game == nil && !failed && Date() < launchDeadline { pump(0.1) }
guard !failed, let app = game, app.bundleURL?.resolvingSymlinksInPath().standardizedFileURL.path == target.resolvingSymlinksInPath().standardizedFileURL.path else {
    print("LAUNCH_SERVICES_OPEN_FAILED"); exit(3)
}
let startupDeadline = Date().addingTimeInterval(15)
while !app.isFinishedLaunching && !app.isTerminated && Date() < startupDeadline { pump(0.1) }
pump(5)
guard app.isFinishedLaunching && !app.isTerminated else { print("APP_WAS_NOT_RUNNING"); exit(4) }
let focused = NSWorkspace.shared.frontmostApplication?.processIdentifier == app.processIdentifier
print("NORMAL_GUI_RUNNING frontmost=\(focused)")
// Launch Services can request a normal quit even in a virtual desktop without keyboard focus.
guard app.terminate() else { print("NORMAL_QUIT_REQUEST_DENIED"); exit(5) }
let quitDeadline = Date().addingTimeInterval(25)
while !app.isTerminated && Date() < quitDeadline { pump(0.1) }
guard app.isTerminated else { print("NORMAL_QUIT_TIMED_OUT"); exit(6) }
print("NORMAL_GUI_QUIT_CONFIRMED")

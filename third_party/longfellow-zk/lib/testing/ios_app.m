// main() of the iOS apps (not upstream). iOS stops an app whose launch takes
// more than 20 s (watchdog 0x8BADF00D), and the main thread of an app has a
// small stack. So main() starts UIKit, and when the scene connects,
// ProofsAppMain() runs on its own thread with an 8 MiB stack, as the main
// thread on macOS; then the process exits with its result. Relative paths
// name files in the app's container.

#import <UIKit/UIKit.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

// The program: test_main.cc or the signing app of tools/ios.
int ProofsAppMain(int argc, char **argv);

static int g_argc;
static char **g_argv;

static void *Run(void *unused) {
  (void)unused;
  const int code = ProofsAppMain(g_argc, g_argv);
  // Not exit(): UIKit keeps running on the main thread.
  fflush(NULL);
  _exit(code);
}

@interface ProofsSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property(strong, nonatomic) UIWindow *window;
@end

@implementation ProofsSceneDelegate
- (void)scene:(UIScene *)scene
    willConnectToSession:(UISceneSession *)session
                 options:(UISceneConnectionOptions *)options {
  self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
  self.window.rootViewController = [[UIViewController alloc] init];
  [self.window makeKeyAndVisible];
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    pthread_attr_t attr;
    pthread_t thread;
    if (pthread_attr_init(&attr) != 0 ||
        pthread_attr_setstacksize(&attr, (size_t)8 << 20) != 0 ||
        pthread_attr_set_qos_class_np(&attr, QOS_CLASS_USER_INTERACTIVE, 0) != 0 ||
        pthread_create(&thread, &attr, Run, NULL) != 0 ||
        pthread_detach(thread) != 0) {
      _exit(1);
    }
  });
}
@end

@interface ProofsAppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation ProofsAppDelegate
@end

int main(int argc, char **argv) {
  g_argc = argc;
  g_argv = argv;
  const char *home = getenv("HOME");
  if (home == NULL || chdir(home) != 0) return 1;
  @autoreleasepool {
    return UIApplicationMain(argc, argv, nil, NSStringFromClass([ProofsAppDelegate class]));
  }
}

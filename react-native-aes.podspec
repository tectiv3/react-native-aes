require "json"

package = JSON.parse(File.read(File.join(__dir__, "package.json")))

Pod::Spec.new do |s|
    s.name         = "react-native-aes"
    s.version      = package["version"]
    s.summary      = package["description"]
    s.homepage     = package["homepage"]
    s.license      = package["license"]
    s.authors      = package["author"]
    s.platforms    = { :ios => "15.1", :visionos => "1.0" }
    s.source       = { :git => package["repository"]["url"].delete_prefix("git+"), :tag => "v#{s.version}" }
    s.source_files = "ios/**/*.{h,m,mm,swift}"
    s.swift_version = "5.9"
    s.pod_target_xcconfig = { "DEFINES_MODULE" => "YES" }

    install_modules_dependencies(s)
end

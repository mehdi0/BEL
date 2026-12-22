# INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
require "sinatra"
require "open3"

# R13 command injection in a Sinatra route
get "/convert" do
  out, _status = Open3.capture2("convert #{params['file']} out.png")
  out
end

# RT5 trap: an argument list starts no shell
get "/convert2" do
  out, _status = Open3.capture2("convert", "./#{params["file"]}", "out.png")
  out
end

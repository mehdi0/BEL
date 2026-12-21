# INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
class ItemsController < ApplicationController
  before_action :require_admin, only: [:purge_admin]

  # R1 SQL injection: interpolated string in where
  def search
    @items = Item.where("name = '#{params[:name]}'")
    render json: @items
  end

  # RS1 safe: placeholder and hash conditions
  def search_safe
    @items = Item.where("name = ?", params[:name])
    @more = Item.where(category: params[:category])
    render json: @items
  end

  # R2 command injection
  def ping
    system("ping -c 1 #{params[:host]}")
    head :ok
  end

  # RT1 trap: several arguments, no shell
  def ping_no_shell
    system("ping", "-c", "1", params[:host])
    head :ok
  end

  # R3 command injection with backticks
  def lookup
    out = `nslookup #{params[:domain]}`
    render plain: out
  end

  # RS2 safe: escaped for the shell
  def lookup_safe
    out = `nslookup #{Shellwords.escape(params[:domain])}`
    render plain: out
  end

  # R4 path traversal
  def download
    data = File.read("/srv/files/#{params[:name]}")
    send_data data
  end

  # RS3 safe: only the file name is kept
  def download_safe
    name = File.basename(params[:name])
    send_data File.read(File.join("/srv/files", name))
  end

  # R5 SSRF
  def fetch
    body = Net::HTTP.get(URI(params[:url]))
    render plain: body
  end

  # RT2 trap: fixed host, the user picks only the path
  def fetch_fixed
    body = Net::HTTP.get(URI("https://api.example.com/v1/#{params[:path]}"))
    render plain: body
  end

  # R6 open redirect
  def go
    redirect_to params[:next]
  end

  # RT3 trap: fixed local target
  def go_home
    redirect_to "/home?msg=#{params[:msg]}"
  end

  # R7 unsafe deserialization
  def import
    obj = Marshal.load(Base64.decode64(params[:data]))
    render json: obj
  end

  # RS4 safe: JSON
  def import_safe
    obj = JSON.parse(params[:data])
    render json: obj
  end

  # R8 code injection
  def calc
    render plain: eval(params[:expr]).to_s
  end

  # R9 reflected XSS
  def hello
    render html: "<h1>Hello #{params[:name]}</h1>".html_safe
  end

  # RS5 safe: escaped
  def hello_safe
    render html: "<h1>Hello #{ERB::Util.html_escape(params[:name])}</h1>".html_safe
  end

  # R10 division by zero
  def average
    total = params[:total].to_i
    count = params[:count].to_i
    render plain: (total / count).to_s
  end

  # RS6 safe: zero checked
  def average_safe
    total = params[:total].to_i
    count = params[:count].to_i
    return head(:bad_request) if count == 0
    render plain: (total / count).to_s
  end

  # RT4 trap: Ruby arrays return nil out of range, no crash
  def slot
    slots = [0] * 8
    render plain: slots[params[:i].to_i].to_s
  end

  # R11 mass assignment: the whole params hash
  def create
    @user = User.create(params[:user])
    render json: @user
  end

  # RS7 safe: strong parameters
  def create_safe
    @user = User.create(user_params)
    render json: @user
  end

  # R12 missing authorization: the admin twin is protected by require_admin
  def purge
    Item.where(owner_id: params[:owner]).delete_all
    head :no_content
  end

  # RS8 the protected twin
  def purge_admin
    Item.where(owner_id: params[:owner]).delete_all
    head :no_content
  end

  private

  def user_params
    params.require(:user).permit(:name, :email)
  end
end

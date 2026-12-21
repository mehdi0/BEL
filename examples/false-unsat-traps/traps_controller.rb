# INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
# Anti false-UNSAT suite, Ruby part: regular-expression anchors.
class TrapsController < ApplicationController
  # T12 command injection: in Ruby ^ and $ match at LINE boundaries, so "x\n; reboot" passes the check
  def t12
    host = params[:host]
    return head(:bad_request) unless host =~ /^[a-z0-9.-]+$/
    system("ping -c 1 #{host}")
  end

  # S12 safe: \A and \z anchor the whole string
  def s12
    host = params[:host]
    return head(:bad_request) unless host.match?(/\A[a-z0-9.-]+\z/)
    system("ping -c 1 #{host}")
  end
end

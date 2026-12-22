class XController < ApplicationController
  def a
    params[:k].constantize.new   # V470
    obj.send(params[:m])   # V470
    system("git", "clone", params[:u])   # V88
    system("git", "clone", "--", params[:u])   # OK
    ENV[params[:e]] = "x"   # V454
    doc.xpath("//a[@b='#{params[:u]}']")   # V643
  end
end

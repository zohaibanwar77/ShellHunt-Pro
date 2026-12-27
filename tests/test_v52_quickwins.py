from pathlib import Path
from shellhunt.scanner import analyze_content, scan_directory, apply_cms_whitelist, FileResult, Finding
from shellhunt.reporting import build_report, write_pdf_report
from shellhunt.i18n import tr
from shellhunt.cli import main
def cats(t,f): return {x.category for x in analyze_content(t,filename=f)}
def test_ruby_rules(): assert "command_execution" in cats("system(params[:cmd])","x.rb")
def test_go_rules(): assert "command_execution" in cats('exec.Command(r.FormValue("c"))',"x.go")
def test_parallel(tmp_path):
    for i in range(10): (tmp_path/f"f{i}.php").write_text("<?php echo 1;")
    assert len(scan_directory(tmp_path,workers=4))==10
def test_cms_whitelist(tmp_path):
    (tmp_path/"wp-includes").mkdir(); (tmp_path/"wp-includes/version.php").write_text("<?php $wp_version='6.0';")
    r=FileResult("wp-includes/foo.php",10,"",score=30,risk="Medium",findings=[Finding("remote_fetch","x")])
    assert apply_cms_whitelist([r],tmp_path)==1 and r.cms_whitelist=="wordpress"
    hi=FileResult("wp-includes/evil.php",10,"",score=90,risk="High")
    assert apply_cms_whitelist([hi],tmp_path)==0
def test_pdf(tmp_path):
    rep=build_report(tmp_path,[]); out=tmp_path/"r.pdf"; write_pdf_report(rep,out)
    assert out.read_bytes().startswith(b"%PDF-")
def test_urdu(): assert tr("ur","overview")!="Overview" and tr("en","overview")=="Overview"
def test_cli_pdf_workers(tmp_path):
    (tmp_path/"a.rb").write_text("puts 1")
    assert main(["--root",str(tmp_path),"--out",str(tmp_path/"rep"),"--pdf","--workers","2","--cms-whitelist"])==0
    assert (tmp_path/"rep.pdf").exists()

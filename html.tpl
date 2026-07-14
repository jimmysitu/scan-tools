<!DOCTYPE html>
<html>
  <head>
    <meta http-equiv="Content-Type" content="text/html; charset=utf-8">
{{- if . }}
    <style>
      * {
        font-family: Arial, Helvetica, sans-serif;
      }
      h1 {
        text-align: center;
      }
      .group-header th {
        font-size: 200%;
      }
      .sub-header th {
        font-size: 150%;
      }
      table, th, td {
        border: 1px solid black;
        border-collapse: collapse;
        white-space: nowrap;
        padding: .3em;
      }
      table {
        margin: 0 auto;
      }
      .severity {
        text-align: center;
        font-weight: bold;
        color: #fafafa;
      }
      .severity-LOW .severity { background-color: #5fbb31; }
      .severity-MEDIUM .severity { background-color: #e9c600; }
      .severity-HIGH .severity { background-color: #ff8800; }
      .severity-CRITICAL .severity { background-color: #e40000; }
      .severity-UNKNOWN .severity { background-color: #747474; }
      .severity-LOW { background-color: #5fbb3160; }
      .severity-MEDIUM { background-color: #e9c60060; }
      .severity-HIGH { background-color: #ff880060; }
      .severity-CRITICAL { background-color: #e4000060; }
      .severity-UNKNOWN { background-color: #74747460; }
      table tr td:first-of-type {
        font-weight: bold;
      }
      .links a,
      .links[data-more-links=on] a {
        display: block;
      }
      .links[data-more-links=off] a:nth-of-type(1n+5) {
        display: none;
      }
      a.toggle-more-links { cursor: pointer; }
      .summary {
        margin: 1.5em auto 2em;
        max-width: 720px;
      }
      .summary th {
        text-align: left;
        width: 60%;
      }
      .summary td {
        text-align: right;
        font-weight: bold;
      }
      .summary .severity-count {
        text-align: center;
        font-weight: bold;
        color: #fafafa;
        min-width: 3em;
      }
      .status-CLEAN .status {
        background-color: #2e7d32;
        color: #fafafa;
        text-align: center;
        font-weight: bold;
      }
      .status-CLEAN { background-color: #2e7d3230; }
      .section-title {
        text-align: center;
        margin: 2em 0 0.5em;
      }
      .vuln-count {
        text-align: center;
      }
      .pkg-path {
        white-space: normal;
        word-break: break-all;
        max-width: 40em;
        font-weight: normal;
      }
    </style>
    <title>{{- escapeXML ( index . 0 ).Target }} - Trivy Report - {{ now }} </title>
    <script>
      window.onload = function() {
        document.querySelectorAll('td.links').forEach(function(linkCell) {
          var links = [].concat.apply([], linkCell.querySelectorAll('a'));
          [].sort.apply(links, function(a, b) {
            return a.href > b.href ? 1 : -1;
          });
          links.forEach(function(link, idx) {
            if (links.length > 3 && 3 === idx) {
              var toggleLink = document.createElement('a');
              toggleLink.innerText = "Toggle more links";
              toggleLink.href = "#toggleMore";
              toggleLink.setAttribute("class", "toggle-more-links");
              linkCell.appendChild(toggleLink);
            }
            linkCell.appendChild(link);
          });
        });
        document.querySelectorAll('a.toggle-more-links').forEach(function(toggleLink) {
          toggleLink.onclick = function() {
            var expanded = toggleLink.parentElement.getAttribute("data-more-links");
            toggleLink.parentElement.setAttribute("data-more-links", "on" === expanded ? "off" : "on");
            return false;
          };
        });
      };
    </script>
  </head>
  <body>
    <h1>{{- escapeXML ( index . 0 ).Target }} - Trivy Report - {{ now }}</h1>
    {{- $totalPkgs := 0 }}
    {{- $affectedPkgs := 0 }}
    {{- $totalVulns := 0 }}
    {{- $critical := 0 }}
    {{- $high := 0 }}
    {{- $medium := 0 }}
    {{- $low := 0 }}
    {{- $unknown := 0 }}
    {{- range . }}
      {{- $vulns := .Vulnerabilities }}
      {{- $totalPkgs = add $totalPkgs (len .Packages) }}
      {{- range .Packages }}
        {{- $pkgID := .ID }}
        {{- $hasVuln := false }}
        {{- range $vulns }}
          {{- if eq .PkgID $pkgID }}{{- $hasVuln = true }}{{- end }}
        {{- end }}
        {{- if $hasVuln }}{{- $affectedPkgs = add $affectedPkgs 1 }}{{- end }}
      {{- end }}
      {{- range .Vulnerabilities }}
        {{- $totalVulns = add $totalVulns 1 }}
        {{- if eq .Vulnerability.Severity "CRITICAL" }}{{- $critical = add $critical 1 }}{{- end }}
        {{- if eq .Vulnerability.Severity "HIGH" }}{{- $high = add $high 1 }}{{- end }}
        {{- if eq .Vulnerability.Severity "MEDIUM" }}{{- $medium = add $medium 1 }}{{- end }}
        {{- if eq .Vulnerability.Severity "LOW" }}{{- $low = add $low 1 }}{{- end }}
        {{- if eq .Vulnerability.Severity "UNKNOWN" }}{{- $unknown = add $unknown 1 }}{{- end }}
      {{- end }}
    {{- end }}
    <table class="summary">
      <tr class="group-header"><th colspan="2">Summary</th></tr>
      <tr><th>Components Scanned</th><td>{{ $totalPkgs }}</td></tr>
      <tr><th>Components Affected</th><td>{{ $affectedPkgs }}</td></tr>
      <tr><th>Components Clean</th><td>{{ sub $totalPkgs $affectedPkgs }}</td></tr>
      <tr><th>Total Vulnerabilities</th><td>{{ $totalVulns }}</td></tr>
      <tr class="sub-header"><th colspan="2">Vulnerabilities by Severity</th></tr>
      <tr class="severity-CRITICAL"><th>CRITICAL</th><td class="severity-count">{{ $critical }}</td></tr>
      <tr class="severity-HIGH"><th>HIGH</th><td class="severity-count">{{ $high }}</td></tr>
      <tr class="severity-MEDIUM"><th>MEDIUM</th><td class="severity-count">{{ $medium }}</td></tr>
      <tr class="severity-LOW"><th>LOW</th><td class="severity-count">{{ $low }}</td></tr>
      <tr class="severity-UNKNOWN"><th>UNKNOWN</th><td class="severity-count">{{ $unknown }}</td></tr>
    </table>
    <h2 class="section-title">Component Details</h2>
    <table>
    {{- range . }}
      {{- $vulns := .Vulnerabilities }}
      {{- $target := .Target }}
      {{- $class := .Class | toString }}
      <tr class="group-header"><th colspan="6">{{ .Type | toString | escapeXML }}</th></tr>
      {{- if (eq (len .Packages) 0) }}
      <tr><th colspan="6">No Components found</th></tr>
      {{- else }}
      <tr class="sub-header">
        <th>Package</th>
        <th>Version</th>
        <th>Arch</th>
        <th>Path</th>
        <th>Status</th>
        <th>Vulnerabilities</th>
      </tr>
        {{- range .Packages }}
          {{- $pkgID := .ID }}
          {{- $n := 0 }}
          {{- $crit := 0 }}
          {{- $high := 0 }}
          {{- $med := 0 }}
          {{- $low := 0 }}
          {{- $unk := 0 }}
          {{- range $vulns }}
            {{- if eq .PkgID $pkgID }}
              {{- $n = add $n 1 }}
              {{- if eq .Vulnerability.Severity "CRITICAL" }}{{- $crit = add $crit 1 }}{{- end }}
              {{- if eq .Vulnerability.Severity "HIGH" }}{{- $high = add $high 1 }}{{- end }}
              {{- if eq .Vulnerability.Severity "MEDIUM" }}{{- $med = add $med 1 }}{{- end }}
              {{- if eq .Vulnerability.Severity "LOW" }}{{- $low = add $low 1 }}{{- end }}
              {{- if eq .Vulnerability.Severity "UNKNOWN" }}{{- $unk = add $unk 1 }}{{- end }}
            {{- end }}
          {{- end }}
          {{- $status := "CLEAN" }}
          {{- if gt $crit 0 }}{{- $status = "CRITICAL" }}
          {{- else if gt $high 0 }}{{- $status = "HIGH" }}
          {{- else if gt $med 0 }}{{- $status = "MEDIUM" }}
          {{- else if gt $low 0 }}{{- $status = "LOW" }}
          {{- else if gt $unk 0 }}{{- $status = "UNKNOWN" }}
          {{- end }}
          {{- $path := .FilePath }}
          {{- if and (eq $path "") (eq $class "lang-pkgs") }}
            {{- $path = $target }}
          {{- end }}
      {{- if eq $status "CLEAN" }}
      <tr class="status-CLEAN">
      {{- else }}
      <tr class="severity-{{ $status }}">
      {{- end }}
        <td class="pkg-name">{{ escapeXML .Name }}</td>
        <td class="pkg-version">{{ escapeXML .Version }}</td>
        <td>{{ escapeXML .Arch }}</td>
        <td class="pkg-path">{{ escapeXML $path }}</td>
        <td class="severity status">{{ $status }}</td>
        <td class="vuln-count">{{ $n }}</td>
      </tr>
        {{- end }}
      {{- end }}
    {{- end }}
    </table>
    <h2 class="section-title">Vulnerability Details</h2>
    <table>
    {{- range . }}
      <tr class="group-header"><th colspan="6">{{ .Type | toString | escapeXML }}</th></tr>
      {{- if (eq (len .Vulnerabilities) 0) }}
      <tr><th colspan="6">No Vulnerabilities found</th></tr>
      {{- else }}
      <tr class="sub-header">
        <th>Package</th>
        <th>Vulnerability ID</th>
        <th>Severity</th>
        <th>Installed Version</th>
        <th>Fixed Version</th>
        <th>Links</th>
      </tr>
        {{- range .Vulnerabilities }}
      <tr class="severity-{{ escapeXML .Vulnerability.Severity }}">
        <td class="pkg-name">{{ escapeXML .PkgName }}</td>
        <td>{{ escapeXML .VulnerabilityID }}</td>
        <td class="severity">{{ escapeXML .Vulnerability.Severity }}</td>
        <td class="pkg-version">{{ escapeXML .InstalledVersion }}</td>
        <td>{{ escapeXML .FixedVersion }}</td>
        <td class="links" data-more-links="off">
          {{- range .Vulnerability.References }}
          <a href={{ escapeXML . | printf "%q" }}>{{ escapeXML . }}</a>
          {{- end }}
        </td>
      </tr>
        {{- end }}
      {{- end }}
      {{- if (eq (len .Misconfigurations ) 0) }}
      <tr><th colspan="6">No Misconfigurations found</th></tr>
      {{- else }}
      <tr class="sub-header">
        <th>Type</th>
        <th>Misconf ID</th>
        <th>Check</th>
        <th>Severity</th>
        <th>Message</th>
      </tr>
        {{- range .Misconfigurations }}
      <tr class="severity-{{ escapeXML .Severity }}">
        <td class="misconf-type">{{ escapeXML .Type }}</td>
        <td>{{ escapeXML .ID }}</td>
        <td class="misconf-check">{{ escapeXML .Title }}</td>
        <td class="severity">{{ escapeXML .Severity }}</td>
        <td class="link" data-more-links="off"  style="white-space:normal;">
          {{ escapeXML .Message }}
          <br>
            <a href={{ escapeXML .PrimaryURL | printf "%q" }}>{{ escapeXML .PrimaryURL }}</a>
          </br>
        </td>
      </tr>
        {{- end }}
      {{- end }}
    {{- end }}
    </table>
{{- else }}
  </head>
  <body>
    <h1>Trivy Returned Empty Report</h1>
{{- end }}
  </body>
</html>

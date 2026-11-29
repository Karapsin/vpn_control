$ErrorActionPreference='Stop'
if($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1){throw 'PowerShell 5.1 required'}
$fixture=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'input.json') -Raw|ConvertFrom-Json
$deployment='33333333-4444-4555-8666-777777777777';$env:COMPUTERNAME='UAC-FIXTURE'
function Need($ok,$reason){if(-not $ok){throw $reason}}
function Get-CimInstance($ClassName,$OperationTimeoutSec){
 if($ClassName -cne 'Win32_ComputerSystemProduct' -or $OperationTimeoutSec -ne 3){throw 'wrong machine producer'}
 [pscustomobject]@{UUID=$script:ObservedUuid}
}
$rows=@(foreach($source in @($fixture.parent,$fixture.child)){
 $tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$errors)
 if($errors.Count){throw ($errors|Out-String)}
 $nodes=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'NeedVisualDeployment'},$true))
 $guard=$null
 if($nodes.Count -eq 1){Invoke-Expression $nodes[0].Extent.Text}
 elseif($nodes.Count -eq 0){
  # Exact v1 predicate, obtained from its real CommandAst. Only the native CIM
  # producer is inert; this executes the original wrong ComputerName decision.
  $commands=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Need' -and $node.Extent.Text.Contains('$env:COMPUTERNAME.ToLowerInvariant()') -and $node.Extent.Text.Contains("'deployment'")},$true))
  if($commands.Count -ne 1){throw 'native identity admission absent'}
  $guard=$commands[0].Extent.Text
 }else{throw 'ambiguous native identity admission'}
 foreach($observed in @($deployment,'55555555-6666-4777-8888-999999999999')){
  $script:ObservedUuid=$observed.ToUpperInvariant();$accepted=$false;$reason=''
  $expected=[pscustomobject]@{deploymentId=$deployment};$wanted=[pscustomobject]@{deploymentId=$deployment}
  try{if($null -eq $guard){NeedVisualDeployment $deployment}else{Invoke-Expression $guard};$accepted=$true}catch{$reason=$_.Exception.Message}
  $discriminator=if($null -ne $guard -and $observed -ceq $deployment -and $reason -ceq 'deployment'){'v1_computer_name_predicate_refused'}else{''}
  [ordered]@{observed=$observed;accepted=$accepted;computerName=$env:COMPUTERNAME;reason=$reason;discriminator=$discriminator}
 }
})
[Console]::WriteLine(($rows|ConvertTo-Json -Compress))

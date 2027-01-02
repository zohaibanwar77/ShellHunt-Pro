$src = "C:\Sites\shop"; $dst = "D:\Backups\shop.zip"
Compress-Archive -Path $src -DestinationPath $dst -Force
Write-Host "backup done"

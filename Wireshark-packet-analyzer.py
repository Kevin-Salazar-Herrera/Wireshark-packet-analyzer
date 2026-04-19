import pyshark
import pprint
import re
import csv
import collections
import os
import time
import sys
from datetime import datetime


BANNER = r'''



%%%######%%%%%
%#******##################
**+++++++******************##*#
*****+==++++++***++**++**+******###
#*%#*#*#*+++#=++*+*****+******+*##%###
***+*%* #*#**%**********+***##**#*#####
****+*+=**%++**+****# ***#****###%%%**#%  
####++++++#++++==+*+**##*+**=++*%##+###*  
*#*##*++*#%     ***+#%#%#+*=+        %%%#
**####%             ##=**+++           %%#%
%% *%%              %*%*%# #%             %%
#+#%%                **+*#%                 
#*+                 *%    #                 
 %*##                +%      % %              %%
 #***#%           %* *       %%%%             #%
 #*#++*%     ##+++##*#        # %##*%        *%%
 #####*==*%# *** %##*           %%#*#%%%###*#*% 
 %#*#+++*%**   ##%% %        %%%%%      %%#*###%
 #++##+#* # #       %     % %%#*%% #    % %     
*#*%%#%%    #% % %+ %#    %#  %+ %%     %% %%%  %
%   ##%  % %    **#%%%#+*+%%+###**## %      %# %%   
%  +    %%  %%#%  % *%%*+**#+=###* %%%   %     %     
* #=%   %        %%%##*+=+* *++** ## %               
# -+    %+     %%%%+#+=++*#%#+*# # %%                
#%-% %##%*      %##++%%%%         %#                 
*+*  ##%*%      # ##++ +-+*%=#  %%                  
#* +=##%%*       +=#++ *+%  #   +  #                
=+*+%#%%*%                                       
#*# %%%##                                      
##%###                                   
##*%#*                                   
##*%*#*                                     
%#####*%                                 
    %#*#*%+                           %%#       
  %%#%###*%%+#%                 %# %%%     
%#%#*#++  #+***%            **    %  
 #%#**%**#  %# # % %% + #%%*         
#%***##*#%##                     
%##****### % % # %             
 %##***%#%**+**####           %%%
                 %*+*+#*#++*####%     % %%%%%              
    ###*=+=+*##%#%%    ##    
    %%%%%*%  %#%##%#%      




 __  ___ __   __  ______    _____ __  ___
|  |/  /|  \ |  |/      \ /  ____|  |/  /
|  '  / |   \|  |  /  \  |  |    |  '  /  
|  .  \ |  |\   |  \  /  |  |____|  .  \  
|__|\__\|__| \__|\ ____ / \______|__|\__\
 __  ___ __   __  ______    _____ __  ___
|  |/  /|  \ |  |/      \ /  ____|  |/  /
|  '  / |   \|  |  /  \  |  |    |  '  /  
|  .  \ |  |\   |  \  /  |  |____|  .  \  
|__|\__\|__| \__|\ ____ / \______|__|\__\
	    		
	    		                          


PCAP file sniffer 1.1
	   
	    

'''

os.system("clear")


print('\n')
print('\n')





DEFAULT_TOP_N = 10

optionsArray = ['Captured_length', 'eth', 'frame_info', 'highest_layer', 'http', 'layers', 'ip', 'length', 'tcp', 'dhcp', 'interface_captured', 'get_raw_packet', 'change file', 'sniff_time', 'Exit', 'See all', 'View specific packet']


terminal_width = os.get_terminal_size().columns


captureType = input("Please specify file extention: .")

os.system("find -name \'*."+captureType+"\'")



file_path = input("Please choose a file: ")

if os.path.exists(file_path):
	pass
else:
	print(f"The file '{file_path}' does not exist.")

# file = '/home/kesh/Downloads/Knock_Knock.pcapng'

run1 = True 




for line in BANNER.strip().split('\n'):
	time.sleep(0.05)
	print(line.center(terminal_width)) 
		

while run1 == True:

	print('\n')

	date = datetime.now()

	print("System reporting functional as of: ")
	print(date)

	print('\n')



	print("		1) Captured_length	2) eth	  	   3) frame_info		4) highest_layer")
	print("		5) http			6) layers   	   7) ip	    		8) length")
	print("		9) tcp 		       10) dhcp		  11) interface_captured  	12) get_raw_packet")
	print("	       13) change file	       14) sniff_time      15) Exit 			16) See all")
	print("	       17) View specific packet")

	print('\n')
	print('\n')
	
	

	selection = int(input("Please select from the following: "))
	
	
	maybeWrong = True
	
	while maybeWrong == True: 


		if selection > 17 or selection < 0: 
			while selection > 16:
				maybeWrong = True
				print("Invalid selection, please try again")
				selection = int(input("Please select from the following: "))
				
				num = selection - 1
			
				selection -= 1
		else: 
			
			num = selection - 1
			
			selection -= 1

			pysharkFilter = optionsArray[num]

		if selection != 15 and selection != 12 and selection != 16 and selection != 3 and selection != 10 and selection != 11 and selection != 13 and selection != 14 and selection != 0 and selection != 1 and selection != 7 and selection != 5 and selection != 2:
			maybeWrong = False
			
			pysharkFilter = optionsArray[num]			
			
			count = 1 
			y = 0
			
			print("DEBUG filter:", repr(pysharkFilter))
			cap = pyshark.FileCapture(file_path, display_filter = pysharkFilter)
			
			for n in cap:
				print("\n")
				print(str(count) + ") ")
				print(n)
				count += 1			
				print("\n")
			cap.close()
			
		elif selection == 14: 
			sys.exit(0)
			
		elif selection == 0 or selection == 1 or selection == 3 or selection == 5 or selection == 7 or selection == 10 or selection == 11 or selection == 13 or selection == 2:
			maybeWrong = False
			
			count = 1
			
			num = selection - 1
			pysharkFilter = optionsArray[num] 
			
			capin = pyshark.FileCapture(file_path)
			
			if selection == 0:
				
				for pkt in capin: 
					print(str(count) + ") " + pkt.captured_length)
					count += 1

			
			elif selection == 1:
				for pkt in capin:
					print("\n")
					print(str(count) + ") ")
					print(pkt.eth)
					count += 1
					print("\n")
					
			elif selection == 2:
				for pkt in capin:
					print("\n")
					print(str(count) + ") ")
					print(pkt.frame_info)
					count += 1
					print("\n")
					
			elif selection == 5:
				for pkt in capin:
					print("\n")
					print(str(count) + ") ")
					print(pkt.layers)
					count += 1
					print("\n")
					
			elif selection == 7:
			
				for pkt in capin:
					print(str(count) + ") " + pkt.length)
					count += 1
			
			elif selection == 3:
						
				for pkt in capin:
					print(str(count) + ") " + pkt.highest_layer)
					count += 1
			
			elif selection == 10:
				for pkt in capin:
					print(str(count) + ") " + str(pkt.interface_captured))
					count +=1 
					
			elif selection == 11:
				for pkt in capin:
					print(str(count) + ") " + str(pkt.get_raw_packet))
					count += 1
					
			elif selection == 13:
				for pkt in capin:
					print(str(count) + ") " + str(pkt.sniff_time))
					count += 1 
					
			capin.close()
			
		elif selection == 12:
			maybeWrong = False
			
			os.system("clear")
			
			captureType = input("Please specify file extention: .")
			os.system("find -name \'*."+captureType+"\'")
			file_path = input("Please choose a file: ")
			
		elif selection == 15: 
			maybeWrong = False
			capper = pyshark.FileCapture(file_path)
			
			count = 1
			
			for packet in capper:
				print("\n")
				print(str(count) + ") ")
				print(packet)
				print("\n")
				count +=1
			capper.close()
			
		elif selection == 16:
			maybeWrong = False
			packetNumber = int(input("Enter the packet number you with to view: "))
			caping = pyshark.FileCapture(file_path)
			print(caping[packetNumber])
			caping.close
			
			

	ending = input("Hit ENTER to continue or CTRL + C to end...")






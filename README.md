This is a collection of [nuclei](https://github.com/projectdiscovery/nuclei) templates based on Praetorian's [Julius](https://github.com/praetorian-inc/julius), an LLM fingerprinter. Rather than create a standalone tool for this, the same identifiers can be used simply as nuclei templates which can be used when running nuclei scans. I have also included the python script to transform them from the probes into the YAML files required by nuclei. This is the command to run it:

`pip install pyyaml`
`python3 juclei.py -i <path/to/probes> -o <output directory>`

The input directory is `probes` by default. 

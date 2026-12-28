

class Color:

    BOLD    = '\033[1m'
    ITALIC  = '\033[3m'
    CYAN    = '\033[1;36m'
    GREEN   = '\033[1;32m'
    BLUE    = '\033[1;34m'
    RED     = '\033[1;31m'
    YELLOW  = '\033[1;33m'
    RESET   = '\033[0m'


    @classmethod
    def status_color(cls, status):
        return {
            1 : cls.CYAN,
            2 : cls.GREEN,
            3 : cls.BLUE,
            4 : cls.RED,
            5 : cls.YELLOW,
        }.get(status // 100, '')
    

    @classmethod
    def disable(cls):
        for name in ('CYAN', 'GREEN', 'BLUE', 'RED', 'YELLOW', 'RESET'):
            setattr(cls, name, '')
            

